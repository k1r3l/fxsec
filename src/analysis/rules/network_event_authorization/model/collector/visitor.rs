use full_moon::{
    ast::{
        Assignment, Expression, FunctionBody, FunctionCall, FunctionDeclaration, GenericFor, If,
        LocalAssignment, LocalFunction, NumericFor, Parameter, Repeat, Return, Var, While,
    },
    node::Node,
    visitors::{Visit, Visitor},
};

use super::super::registration::{
    HandlerSignature, RegistrationAlias, registration_alias_for_target,
};
use super::{
    Binding, BreakScanner, EventCollector, FunctionBinding, MAX_MODEL_WORK, PendingAssignment,
    Registration, call_arguments, event_call_target, numeric_for_iteration_count, static_truth,
    variable_write_target,
};

impl Visitor for EventCollector {
    fn visit_block(&mut self, _: &full_moon::ast::Block) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        self.push_scope();
    }

    fn visit_block_end(&mut self, _: &full_moon::ast::Block) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if self.work_units < MAX_MODEL_WORK {
            self.refresh_closed_captures();
        }
        let _ = self.scopes.pop();
        let _ = self.scope_ids.pop();
    }

    fn visit_function_body(&mut self, body: &FunctionBody) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        let key = body as *const _ as usize;
        let eager = self.eager_bodies.contains(&key);
        let arguments = self.call_bindings.remove(&key).unwrap_or_default();
        self.execution_contexts.push(eager);
        self.function_continues.push(true);
        self.function_diverges.push(false);
        self.push_scope();
        for (index, parameter) in body.parameters().iter().enumerate() {
            if let Parameter::Name(name) = parameter {
                self.bind_current(
                    name.token().to_string(),
                    arguments.get(index).cloned().unwrap_or(Binding::Unknown),
                );
            }
        }
    }

    fn visit_function_body_end(&mut self, body: &FunctionBody) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if self.work_units < MAX_MODEL_WORK {
            self.refresh_closed_captures();
        }
        let _ = self.scopes.pop();
        let _ = self.scope_ids.pop();
        let _ = self.execution_contexts.pop();
        let _ = self.function_continues.pop();
        let position = body.start_position().unwrap_or_default();
        if self.function_diverges.pop() == Some(true)
            && self
                .active_calls
                .contains(&(position.line(), position.character()))
        {
            self.diverging_bodies.insert(body as *const _ as usize);
        }
    }

    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if !self.is_executing() {
            self.pending_locals.push(Vec::new());
            return;
        }
        if !self.consume_work() {
            self.pending_locals.push(Vec::new());
            return;
        }
        let bindings = assignment
            .names()
            .iter()
            .enumerate()
            .map(|(index, name)| {
                // Lua binds every declared local, including names with no matching
                // right-hand-side expression (which receive nil).  Keeping that
                // Unknown binding is essential: it shadows a same-named native.
                let binding = assignment
                    .expressions()
                    .iter()
                    .nth(index)
                    .map(|expression| self.binding_for_expression(expression))
                    .unwrap_or(Binding::Unknown);
                (name.token().to_string(), binding)
            })
            .collect::<Vec<_>>();
        self.pending_locals.push(bindings);
    }

    fn visit_local_assignment_end(&mut self, _: &LocalAssignment) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if let Some(bindings) = self.pending_locals.pop() {
            for (name, binding) in bindings {
                self.bind_current(name.clone(), binding.clone());
                self.track_module_table(&name, &binding, true);
            }
        }
    }

    fn visit_local_function(&mut self, function: &LocalFunction) {
        if !self.is_executing() || self.suppressed_if_depth > 0 || !self.consume_work() {
            return;
        }
        let name = function.name().token().to_string();
        let mut captured_names = self.scope_names();
        if let Some(names) = captured_names.last_mut() {
            names.insert(name.clone());
        }
        self.bind_current(
            name,
            Binding::Function(FunctionBinding {
                body: Box::new(function.body().clone()),
                captured_names,
                captured_scope_ids: self.scope_ids.clone(),
                captured_scopes: self.scopes.clone(),
            }),
        );
    }

    fn visit_function_declaration(&mut self, function: &FunctionDeclaration) {
        if !self.is_executing() || self.suppressed_if_depth > 0 || !self.consume_work() {
            return;
        }
        let mut names = function
            .name()
            .names()
            .iter()
            .map(|name| name.token().to_string());
        let Some(mut target) = names.next() else {
            return;
        };
        for name in names {
            target.push('.');
            target.push_str(&name);
        }
        if let Some(method) = function.name().method_name() {
            target.push('.');
            target.push_str(&method.token().to_string());
        }
        if target.contains('.') {
            self.record_module_function(
                &target,
                function.name().method_name().is_some(),
                Some(function.body()),
            );
            self.mark_native_field_write(&target);
        } else {
            let is_global = self.scopes.iter().all(|scope| !scope.contains_key(&target));
            let previous = self.global_functions.get(&target).cloned();
            self.assign(target.clone(), Binding::Unknown);
            if is_global {
                self.record_global_function(target, function.body(), previous);
            }
        }
    }

    fn visit_assignment(&mut self, assignment: &Assignment) {
        if !self.is_executing() || self.suppressed_if_depth > 0 {
            return;
        }
        if !self.consume_work() {
            self.pending_assignments.push(PendingAssignment {
                bindings: Vec::new(),
                field_writes: Vec::new(),
                module_functions: Vec::new(),
            });
            return;
        }

        let bindings = assignment
            .variables()
            .iter()
            .enumerate()
            .filter_map(|(index, variable)| {
                let Var::Name(name) = variable else {
                    return None;
                };
                let binding = assignment
                    .expressions()
                    .iter()
                    .nth(index)
                    .map(|expression| self.binding_for_expression(expression))
                    .unwrap_or(Binding::Unknown);
                Some((name.token().to_string(), binding))
            })
            .collect::<Vec<_>>();
        let field_writes = assignment
            .variables()
            .iter()
            .filter_map(|variable| {
                variable_write_target(variable, &|expression| self.static_field_key(expression))
            })
            .filter(|(target, dynamic)| *dynamic || target.contains('.'))
            .collect::<Vec<_>>();
        let module_functions = assignment
            .variables()
            .iter()
            .zip(assignment.expressions().iter())
            .filter_map(|(variable, expression)| {
                let Expression::Function(function) = expression else {
                    return None;
                };
                let (target, false) =
                    variable_write_target(variable, &|key| self.static_field_key(key))?
                else {
                    return None;
                };
                Some((target, function.body().clone()))
            })
            .collect::<Vec<_>>();
        self.pending_assignments.push(PendingAssignment {
            bindings,
            field_writes,
            module_functions,
        });
    }

    fn visit_assignment_end(&mut self, _: &Assignment) {
        if !self.is_executing() || self.suppressed_if_depth > 0 {
            return;
        }
        if let Some(pending) = self.pending_assignments.pop() {
            for (name, binding) in pending.bindings {
                self.assign(name.clone(), binding.clone());
                self.track_module_table(&name, &binding, false);
            }
            for (target, dynamic) in pending.field_writes {
                if dynamic {
                    self.invalidate_module_table(
                        target.split(['.', '[']).next().unwrap_or(&target),
                    );
                } else {
                    let body = pending
                        .module_functions
                        .iter()
                        .find(|(known, _)| *known == target)
                        .map(|(_, body)| body);
                    self.record_module_function(&target, false, body);
                }
                self.forget_table_entries(&target);
                if dynamic {
                    self.mark_computed_field_write(&target);
                } else {
                    self.mark_native_field_write(&target);
                }
            }
        }
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        if !self.is_executing() || self.suppressed_if_depth > 0 || !self.consume_work() {
            return;
        }
        self.mark_immediately_executed_callback(call);
        self.mark_immediately_invoked_function(call);
        self.mark_core_object_event_callback(call);
        let Some(target) = event_call_target(call, &|expression| self.static_field_key(expression))
        else {
            return;
        };
        if target == "exports" {
            self.record_own_export(call);
        }
        if !target.contains('.')
            && let Some(Binding::Function(function)) = self.resolve(&target).cloned()
        {
            self.pending_local_calls
                .insert(call as *const _ as usize, (target, function));
            return;
        }
        let alias = self.resolve(&target).and_then(|binding| match binding {
            Binding::RegistrationAlias(alias) => Some(alias),
            Binding::Constant(_)
            | Binding::Boolean(_)
            | Binding::Function(_)
            | Binding::TableAlias(_)
            | Binding::Table(_)
            | Binding::Unknown => None,
        });
        let position = call.start_position().unwrap_or_default();
        let line = position.line();
        let column = position.character();
        let helpers = self.visible_functions();

        if target == "RegisterCommand" && self.resolve(&target).is_none() {
            // Only `true`, written there or held by a name that holds
            // nothing else, restricts the command; anything else may leave
            // it open to every player.
            let restricted = call_arguments(call).get(2).is_some_and(|flag| match flag {
                Expression::Symbol(_) => static_truth(flag) == Some(true),
                Expression::Var(Var::Name(name)) => matches!(
                    self.resolve(&name.token().to_string()),
                    Some(Binding::Boolean(true))
                ),
                _ => false,
            });
            self.record_callback(
                call,
                HandlerSignature::Command { restricted },
                helpers,
                line,
                column,
            );
            return;
        }
        let native_target = self.canonical_native_target(&target);
        let direct_native = native_target
            .as_ref()
            .is_some_and(|target| self.native_target_is_unshadowed(target));
        if matches!(alias, Some(RegistrationAlias::Handler))
            || (native_target.as_deref() == Some("AddEventHandler") && direct_native)
        {
            if let Some(event_name) = self.registration_event(call) {
                self.registrations.push(Registration::Handler {
                    event_name,
                    handler: self.handler_argument(call, 1),
                    helpers,
                    core_aliases: self.visible_core_aliases(),
                    local_names: self.local_names(),
                    path: self.branch_path.clone(),
                    line,
                    column,
                });
            }
            return;
        }

        match alias {
            Some(RegistrationAlias::Network) => self.record_network(call, helpers, line, column),
            Some(RegistrationAlias::Callback(signature)) => {
                self.record_callback(call, *signature, helpers, line, column)
            }
            Some(RegistrationAlias::Handler) => unreachable!("handled above"),
            None => {
                if direct_native && let Some(target) = native_target.as_deref() {
                    match registration_alias_for_target(target, &self.callbacks) {
                        Some(RegistrationAlias::Network) => {
                            self.record_network(call, helpers, line, column)
                        }
                        Some(RegistrationAlias::Callback(signature)) => {
                            self.record_callback(call, signature, helpers, line, column)
                        }
                        Some(RegistrationAlias::Handler) | None => {}
                    }
                }
            }
        }
    }

    fn visit_function_call_end(&mut self, call: &FunctionCall) {
        if self.suppressed_if_depth > 0 || !self.is_executing() {
            return;
        }
        if let Some((target, function)) = self
            .pending_local_calls
            .remove(&(call as *const _ as usize))
        {
            self.visit_called_local_function(&target, function, call);
        }
    }

    fn visit_if(&mut self, statement: &If) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        if !self.consume_work() {
            self.suppressed_if_depth = 1;
            return;
        }

        self.next_branch_id += 1;
        let branch_id = self.next_branch_id;
        let mut fallthrough = self.branch_state();
        let mut outcomes = Vec::new();
        let mut may_reach_next_arm = true;
        let arms = std::iter::once((statement.condition(), statement.block())).chain(
            statement
                .else_if()
                .into_iter()
                .flatten()
                .map(|arm| (arm.condition(), arm.block())),
        );
        for (arm_index, (condition, block)) in arms.enumerate() {
            if !may_reach_next_arm {
                break;
            }
            self.restore_branch_state(&fallthrough);
            condition.visit(self);
            fallthrough = self.branch_state();
            let truth = static_truth(condition);
            if truth != Some(false) {
                self.branch_path.push((branch_id, arm_index));
                block.visit(self);
                let _ = self.branch_path.pop();
                outcomes.push(self.branch_state());
            }
            if truth == Some(true) {
                may_reach_next_arm = false;
            }
        }
        if may_reach_next_arm {
            self.restore_branch_state(&fallthrough);
            if let Some(block) = statement.else_block() {
                let arm_index = statement.else_if().map_or(1, |arms| arms.len() + 1);
                self.branch_path.push((branch_id, arm_index));
                block.visit(self);
                let _ = self.branch_path.pop();
                outcomes.push(self.branch_state());
            } else {
                outcomes.push(fallthrough);
            }
        }
        self.merge_branch_states(outcomes);
        if !self.current_continues() && self.execution_contexts.is_empty() {
            self.record_terminal_exit(statement);
        }
        // The visitor will descend into this If again after this hook. The
        // branches were already visited with separate states above.
        self.suppressed_if_depth = 1;
    }

    fn visit_if_end(&mut self, _: &If) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_while(&mut self, statement: &While) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        statement.condition().visit(self);
        if self.consume_work() && static_truth(statement.condition()) != Some(false) {
            self.visit_optional_loop_body(statement.block(), &[], 1, true);
            if static_truth(statement.condition()) == Some(true) {
                let mut breaks = BreakScanner::default();
                statement.block().visit(&mut breaks);
                if !breaks.found {
                    let diverges = self.is_executing() && !breaks.returns;
                    self.set_current_continues(false);
                    if diverges {
                        self.set_current_diverges(true);
                    }
                }
            }
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_while_end(&mut self, _: &While) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_numeric_for(&mut self, statement: &NumericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        statement.start().visit(self);
        statement.end().visit(self);
        if let Some(step) = statement.step() {
            step.visit(self);
        }
        let count = numeric_for_iteration_count(statement);
        if self.consume_work() && count != Some(0) {
            let mut breaks = BreakScanner::default();
            statement.block().visit(&mut breaks);
            self.visit_optional_loop_body(
                statement.block(),
                &[statement.index_variable().token().to_string()],
                if breaks.found { 1 } else { count.unwrap_or(1) },
                count.is_none(),
            );
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_numeric_for_end(&mut self, _: &NumericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_generic_for(&mut self, statement: &GenericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        for expression in statement.expressions() {
            expression.visit(self);
        }
        if self.consume_work() {
            let names = statement
                .names()
                .iter()
                .map(|name| name.token().to_string())
                .collect::<Vec<_>>();
            let expressions = statement.expressions().iter().collect::<Vec<_>>();
            if let Some(entries) = self.pairs_loop_entries(&expressions) {
                self.visit_table_loop_body(statement.block(), &names, entries);
            } else {
                self.visit_optional_loop_body(statement.block(), &names, 1, true);
            }
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_generic_for_end(&mut self, _: &GenericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_repeat(&mut self, statement: &Repeat) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        if self.consume_work() {
            // In Lua, locals declared in a repeat body remain visible to until.
            self.push_scope();
            for child in statement.block().stmts() {
                child.visit(self);
            }
            if let Some(last) = statement.block().last_stmt() {
                last.visit(self);
            }
            if self.is_executing() {
                statement.until().visit(self);
            }
            self.refresh_closed_captures();
            let _ = self.scopes.pop();
            let _ = self.scope_ids.pop();
            if static_truth(statement.until()) == Some(false) {
                let mut breaks = BreakScanner::default();
                statement.block().visit(&mut breaks);
                if !breaks.found {
                    let diverges = self.is_executing() && !breaks.returns;
                    self.set_current_continues(false);
                    if diverges {
                        self.set_current_diverges(true);
                    }
                }
            }
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_repeat_end(&mut self, _: &Repeat) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_return_end(&mut self, statement: &Return) {
        if self.suppressed_if_depth > 0 || !self.is_executing() {
            return;
        }
        if self.execution_contexts.is_empty() {
            self.record_terminal_exit(statement);
        }
        self.set_current_continues(false);
        self.set_current_diverges(false);
    }
}
