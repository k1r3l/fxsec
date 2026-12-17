use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use full_moon::ast::{
    Assignment, BinOp, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall,
    FunctionDeclaration, If, LastStmt, LocalAssignment, Prefix, Stmt, Suffix, Var,
};

use crate::analysis::Finding;

use super::model::{EventModel, Handler, ParameterTrust};
use crate::policy::{CooldownSpec, Policy};

mod counts;
mod guards;
mod sinks;
mod state;
mod syntax;
use state::{Guards, SourcePlayer, ValueFact, join_branch_facts};
use syntax::{
    block_returns, call_or_method_arguments, call_or_method_target, numeric_for_runs,
    static_field_path, static_number, static_truth, variable_root_name,
};

pub(super) fn analyze(model: &EventModel, policy: &Policy, resource_name: &str) -> Vec<Finding> {
    model
        .handlers()
        .iter()
        .flat_map(|handler| analyze_handler(handler, policy, resource_name))
        .collect()
}

fn analyze_handler(handler: &Handler, policy: &Policy, resource_name: &str) -> Vec<Finding> {
    let mut visitor = FlowVisitor::new(&handler.path, handler, policy, resource_name);
    visitor.analyze_block(handler.body.block());
    visitor.findings
}

struct FlowVisitor<'a> {
    path: &'a Path,
    policy: &'a Policy,
    cooldowns: &'a [CooldownSpec],
    resource_name: &'a str,
    facts: HashMap<String, ValueFact>,
    parameter_names: HashSet<String>,
    local_scopes: Vec<HashMap<String, Option<ValueFact>>>,
    local_rebound_scopes: Vec<HashMap<String, HashSet<String>>>,
    rebound_table_paths: HashSet<String>,
    definitely_rebound_paths: HashSet<String>,
    helpers: &'a HashMap<String, FunctionBody>,
    core_aliases: &'a HashMap<String, String>,
    active_helpers: HashSet<String>,
    guards: Guards,
    terminated: bool,
    findings: Vec<Finding>,
}

impl<'a> FlowVisitor<'a> {
    fn new(
        path: &'a Path,
        handler: &'a Handler,
        policy: &'a Policy,
        resource_name: &'a str,
    ) -> Self {
        let mut facts = HashMap::from([(String::from("source"), ValueFact::TrustedSource)]);
        for parameter in &handler.parameters {
            facts.insert(
                parameter.name.clone(),
                match parameter.trust {
                    ParameterTrust::ClientControlled => ValueFact::ClientControlled,
                    ParameterTrust::TrustedSource => ValueFact::TrustedSource,
                    ParameterTrust::Callback => ValueFact::ServerDerived,
                },
            );
        }
        Self {
            path,
            policy,
            cooldowns: policy.cooldowns(),
            resource_name,
            facts,
            parameter_names: handler
                .parameters
                .iter()
                .map(|parameter| parameter.name.clone())
                .collect(),
            local_scopes: Vec::new(),
            local_rebound_scopes: Vec::new(),
            rebound_table_paths: HashSet::new(),
            definitely_rebound_paths: HashSet::new(),
            helpers: &handler.helpers,
            core_aliases: &handler.core_aliases,
            active_helpers: HashSet::new(),
            guards: Guards::default(),
            terminated: false,
            findings: Vec::new(),
        }
    }

    fn fact(&self, expression: &Expression) -> ValueFact {
        match expression {
            Expression::Var(variable) => self.variable_fact(variable),
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.fact(expression),
            Expression::BinaryOperator { lhs, rhs, .. } => self.fact(lhs).join(self.fact(rhs)),
            Expression::TableConstructor(table) => table
                .fields()
                .iter()
                .map(|field| match field {
                    Field::ExpressionKey { key, value, .. } => {
                        self.fact(key).join(self.fact(value))
                    }
                    Field::NameKey { value, .. } | Field::NoKey(value) => self.fact(value),
                    #[allow(unreachable_patterns)]
                    _ => ValueFact::ServerDerived,
                })
                .fold(ValueFact::ServerDerived, ValueFact::join),
            Expression::FunctionCall(call) => self.call_result_fact(call),
            Expression::Number(_) | Expression::String(_) | Expression::Symbol(_) => {
                ValueFact::ServerDerived
            }
            _ => ValueFact::Unknown,
        }
    }

    fn variable_fact(&self, variable: &Var) -> ValueFact {
        match variable {
            Var::Name(name) => {
                let name = name.token().to_string();
                self.facts
                    .get(&name)
                    .copied()
                    .or_else(|| {
                        self.is_server_config_root(&name)
                            .then_some(ValueFact::ServerDerived)
                    })
                    .unwrap_or(ValueFact::Unknown)
            }
            Var::Expression(expression) => {
                let path = static_field_path(expression).unwrap_or_else(|| expression.to_string());
                if let Some(fact) = self.facts.get(&path) {
                    return *fact;
                }
                let root = variable_root_name(expression);
                if let Some(config) = root
                    .as_deref()
                    .filter(|root| self.is_server_config_root(root))
                {
                    if let Some(fact) = self.facts.get(config) {
                        return *fact;
                    }
                    if let Some(field) = expression.suffixes().find_map(|suffix| match suffix {
                        Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                            Some(name.token().to_string())
                        }
                        _ => None,
                    }) && let Some(fact) = self.facts.get(&format!("{config}.{field}"))
                    {
                        return *fact;
                    }
                    return ValueFact::ServerConfigured;
                }
                root.and_then(|name| self.facts.get(&name).copied())
                    .unwrap_or(ValueFact::Unknown)
            }
            #[allow(unreachable_patterns)]
            _ => ValueFact::Unknown,
        }
    }

    /// Rewrites a call target spelled through a file-level framework alias
    /// to the framework's canonical path, so `Core.Functions.GetPlayer`
    /// matches the `QBCore.Functions.GetPlayer` contract after
    /// `local Core = exports['qb-core']:GetCoreObject()`. The alias is not
    /// applied when the handler shadows or reassigns its name.
    fn canonical_target(&self, target: String) -> String {
        let Some((root, rest)) = target.split_once('.') else {
            return target;
        };
        match self.core_aliases.get(root) {
            Some(table)
                if !self.parameter_names.contains(root)
                    && !self
                        .local_scopes
                        .iter()
                        .any(|scope| scope.contains_key(root))
                    && !self.is_rebound_target(root) =>
            {
                format!("{table}.{rest}")
            }
            _ => target,
        }
    }

    fn call_result_fact(&self, call: &FunctionCall) -> ValueFact {
        let target = call_or_method_target(call).map(|target| self.canonical_target(target));
        if target
            .as_deref()
            .is_some_and(|target| self.is_shadowed_root(target) || self.is_rebound_target(target))
        {
            return ValueFact::Unknown;
        }
        let arguments = call_or_method_arguments(call);
        match target.as_deref() {
            Some("GetGameTimer") if arguments.is_empty() => ValueFact::ServerTimer,
            Some("tonumber") | Some("tostring") => arguments
                .first()
                .map(|argument| self.fact(argument))
                .unwrap_or(ValueFact::Unknown),
            Some("string.format") => arguments
                .iter()
                .map(|argument| self.fact(argument))
                .fold(ValueFact::ServerDerived, ValueFact::join),
            Some(known_target)
                if known_target == "GetPlayerPed" || self.policy.is_player_lookup(known_target) =>
            {
                arguments
                    .first()
                    .map(|argument| match self.fact(argument) {
                        ValueFact::TrustedSource | ValueFact::ServerDerived => {
                            if self.policy.is_player_lookup(known_target) {
                                ValueFact::ServerPlayer
                            } else {
                                ValueFact::ServerDerived
                            }
                        }
                        fact if fact.is_client_influenced() => {
                            if self.policy.is_player_lookup(known_target) {
                                ValueFact::ClientPlayer
                            } else {
                                ValueFact::ClientControlled
                            }
                        }
                        _ => ValueFact::Unknown,
                    })
                    .unwrap_or(ValueFact::Unknown)
            }
            Some("GetEntityCoords") => arguments
                .first()
                .map(|argument| match self.fact(argument) {
                    ValueFact::ServerDerived | ValueFact::ServerCoordinates => {
                        ValueFact::ServerCoordinates
                    }
                    fact if fact.is_client_influenced() => ValueFact::ClientControlled,
                    _ => ValueFact::Unknown,
                })
                .unwrap_or(ValueFact::Unknown),
            _ => ValueFact::Unknown,
        }
    }

    fn bind(&mut self, name: String, fact: ValueFact) {
        self.invalidate_purchase_name(&name);
        self.invalidate_player_views(&name);
        self.invalidate_count_local(&name);
        self.invalidate_cooldown_path(&name);
        if !self
            .local_scopes
            .iter()
            .any(|scope| scope.contains_key(&name))
            && !self.parameter_names.contains(&name)
        {
            self.rebound_table_paths.insert(name.clone());
        }
        if !name.contains(['.', '[']) {
            let prefix = format!("{name}.");
            self.facts.retain(|key, _| !key.starts_with(&prefix));
        }
        self.facts.insert(name, fact);
    }

    fn invalidate_purchase_name(&mut self, name: &str) {
        if self.guards.source_player_name() == Some(name) {
            self.guards.source_player = None;
        }
        if self
            .guards
            .payment
            .catalog_price
            .as_ref()
            .is_some_and(|(price, item)| price == name || item == name)
        {
            self.guards.payment.catalog_price = None;
            self.guards.payment.validated_price = None;
        }
        if self
            .guards
            .payment
            .validated_price
            .as_ref()
            .is_some_and(|(price, item)| price == name || item == name)
        {
            self.guards.payment.validated_price = None;
        }
        if self.guards.payment.paid_item.as_deref() == Some(name) {
            self.guards.payment.paid_item = None;
        }
        if self.guards.payment.sold_price.as_deref() == Some(name) {
            self.guards.payment.sold_price = None;
        }
    }

    fn invalidate_cooldown_path(&mut self, path: &str) {
        let invalidates = |slot: &Option<String>| {
            slot.as_ref()
                .is_some_and(|slot| slot == path || slot.starts_with(&format!("{path}.")))
        };
        if invalidates(&self.guards.cooldown_table) {
            self.guards.cooldown_table = None;
        }
        if invalidates(&self.guards.cooldown_written_table) {
            self.guards.cooldown_written_table = None;
        }
    }

    fn bind_local(&mut self, name: String, fact: ValueFact) {
        if self
            .local_scopes
            .last()
            .is_some_and(|scope| !scope.contains_key(&name))
        {
            let prefix = format!("{name}.");
            let previous = self
                .definitely_rebound_paths
                .iter()
                .filter(|path| *path == &name || path.starts_with(&prefix))
                .cloned()
                .collect();
            self.local_rebound_scopes
                .last_mut()
                .expect("local rebound scope")
                .insert(name.clone(), previous);
            self.definitely_rebound_paths
                .retain(|path| path != &name && !path.starts_with(&prefix));
        }
        if let Some(scope) = self.local_scopes.last_mut() {
            scope
                .entry(name.clone())
                .or_insert_with(|| self.facts.get(&name).copied());
            let prefix = format!("{name}.");
            for (key, value) in self
                .facts
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
            {
                scope.entry(key.clone()).or_insert(Some(*value));
            }
        }
        self.bind(name, fact);
    }

    fn table_field_facts(&self, expression: &Expression) -> Vec<(String, ValueFact)> {
        let Expression::TableConstructor(table) = expression else {
            return Vec::new();
        };
        table
            .fields()
            .iter()
            .filter_map(|field| match field {
                Field::NameKey { key, value, .. } => {
                    Some((key.token().to_string(), self.fact(value)))
                }
                _ => None,
            })
            .collect()
    }

    fn bind_table_fields(&mut self, name: &str, fields: &[(String, ValueFact)]) {
        for (key, fact) in fields {
            let path = format!("{name}.{key}");
            if let Some(scope) = self.local_scopes.last_mut()
                && scope.contains_key(name)
            {
                scope
                    .entry(path.clone())
                    .or_insert_with(|| self.facts.get(&path).copied());
            }
            self.facts.insert(path, *fact);
        }
    }

    /// A configured server configuration root that no handler local or
    /// parameter shadows.
    fn is_server_config_root(&self, name: &str) -> bool {
        self.policy.is_server_config_root(name, self.resource_name) && !self.is_shadowed_root(name)
    }

    fn is_shadowed_root(&self, target: &str) -> bool {
        let root = target.split('.').next().unwrap_or(target);
        if self
            .policy
            .player_method(target)
            .is_some_and(|(receiver, _)| self.is_player_receiver(receiver))
        {
            return false;
        }
        self.parameter_names.contains(root)
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
    }

    fn is_rebound_target(&self, target: &str) -> bool {
        Self::paths_rebind_target(&self.rebound_table_paths, target)
    }

    fn is_definitely_rebound_target(&self, target: &str) -> bool {
        Self::paths_rebind_target(&self.definitely_rebound_paths, target)
    }

    fn is_local_path(&self, path: &str) -> bool {
        let root = path.split('.').next().unwrap_or(path);
        self.parameter_names.contains(root)
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
    }

    fn paths_rebind_target(paths: &HashSet<String>, target: &str) -> bool {
        let mut candidate = target;
        loop {
            if paths.contains(candidate) {
                return true;
            }
            let Some((parent, _)) = candidate.rsplit_once('.') else {
                return false;
            };
            candidate = parent;
        }
    }

    fn intersect_rebound_paths(left: HashSet<String>, right: HashSet<String>) -> HashSet<String> {
        left.iter()
            .filter(|path| Self::paths_rebind_target(&right, path))
            .chain(
                right
                    .iter()
                    .filter(|path| Self::paths_rebind_target(&left, path)),
            )
            .cloned()
            .collect()
    }
}

impl FlowVisitor<'_> {
    fn analyze_block(&mut self, block: &Block) {
        self.local_scopes.push(HashMap::new());
        self.local_rebound_scopes.push(HashMap::new());
        for statement in block.stmts() {
            if self.terminated {
                break;
            }
            match statement {
                Stmt::LocalAssignment(assignment) => self.bind_local_assignment(assignment),
                Stmt::Assignment(assignment) => self.bind_assignment(assignment),
                Stmt::FunctionDeclaration(function) => self.bind_function_declaration(function),
                Stmt::LocalFunction(function) => {
                    self.bind_local(function.name().token().to_string(), ValueFact::Unknown);
                }
                Stmt::FunctionCall(call) => {
                    self.inspect_call_tree(call);
                    self.observe_cooldown_arm(call);
                }
                Stmt::If(statement) => self.analyze_if(statement),
                Stmt::Do(statement) => self.analyze_block(statement.block()),
                Stmt::GenericFor(statement) => {
                    for expression in statement.expressions() {
                        self.inspect_expression_calls(expression);
                    }
                    let fact = if statement
                        .expressions()
                        .iter()
                        .any(|expression| self.condition_uses_client_data(expression))
                    {
                        ValueFact::ClientControlled
                    } else {
                        ValueFact::Unknown
                    };
                    self.analyze_loop_body(
                        statement.block(),
                        statement
                            .names()
                            .iter()
                            .map(|name| (name.token().to_string(), fact))
                            .collect(),
                        false,
                    );
                }
                Stmt::NumericFor(statement) => {
                    self.inspect_expression_calls(statement.start());
                    self.inspect_expression_calls(statement.end());
                    if let Some(step) = statement.step() {
                        self.inspect_expression_calls(step);
                    }
                    match numeric_for_runs(statement) {
                        Some(true) => self.analyze_loop_body(
                            statement.block(),
                            vec![(
                                statement.index_variable().token().to_string(),
                                ValueFact::ServerDerived,
                            )],
                            true,
                        ),
                        None => self.analyze_loop_body(
                            statement.block(),
                            vec![(
                                statement.index_variable().token().to_string(),
                                ValueFact::ServerDerived,
                            )],
                            false,
                        ),
                        Some(false) => {}
                    }
                }
                Stmt::Repeat(statement) => self.analyze_block(statement.block()),
                Stmt::While(statement) => {
                    self.inspect_expression_calls(statement.condition());
                    match static_truth(statement.condition()) {
                        Some(true) => self.analyze_block(statement.block()),
                        None => self.analyze_optional_loop(statement.block()),
                        Some(false) => {}
                    }
                }
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
        if !self.terminated
            && let Some(LastStmt::Return(statement)) = block.last_stmt()
        {
            for expression in statement.returns() {
                self.inspect_expression_calls(expression);
            }
            self.terminated = true;
        }
        self.exit_scope();
    }

    fn exit_scope(&mut self) {
        let saved_rebounds = self
            .local_rebound_scopes
            .pop()
            .expect("local rebound scope");
        for (name, previous) in self.local_scopes.pop().expect("block scope") {
            if let Some(saved) = saved_rebounds.get(&name) {
                let prefix = format!("{name}.");
                self.definitely_rebound_paths
                    .retain(|path| path != &name && !path.starts_with(&prefix));
                self.definitely_rebound_paths.extend(saved.iter().cloned());
            }
            self.invalidate_purchase_name(&name);
            self.invalidate_player_views(&name);
            self.invalidate_count_local(&name);
            self.invalidate_cooldown_path(&name);
            if let Some(previous) = previous {
                self.facts.insert(name, previous);
            } else {
                self.facts.remove(&name);
            }
        }
    }

    fn analyze_loop_body(
        &mut self,
        block: &Block,
        bindings: Vec<(String, ValueFact)>,
        must_run: bool,
    ) {
        self.local_scopes.push(HashMap::new());
        self.local_rebound_scopes.push(HashMap::new());
        for (name, fact) in bindings {
            self.bind_local(name, fact);
        }
        if must_run {
            self.analyze_block(block);
        } else {
            self.analyze_optional_loop(block);
        }
        self.exit_scope();
    }

    fn bind_local_assignment(&mut self, assignment: &LocalAssignment) {
        let values = assignment
            .expressions()
            .iter()
            .map(|expression| {
                self.inspect_expression_calls(expression);
                self.fact(expression)
            })
            .collect::<Vec<_>>();
        let fields = assignment
            .expressions()
            .iter()
            .map(|expression| self.table_field_facts(expression))
            .collect::<Vec<_>>();
        for (index, name) in assignment.names().iter().enumerate() {
            let name = name.token().to_string();
            self.bind_local(
                name.clone(),
                values.get(index).copied().unwrap_or(ValueFact::Unknown),
            );
            if let Some(expression) = assignment.expressions().iter().nth(index) {
                self.record_purchase_binding(&name, expression);
                self.record_player_view(&name, expression);
                self.record_count_local(&name, expression);
            }
            if let Some(fields) = fields.get(index) {
                self.bind_table_fields(&name, fields);
            }
        }
    }

    fn record_purchase_binding(&mut self, name: &str, expression: &Expression) {
        if let Expression::FunctionCall(call) = expression
            && let Some(lookup) = call_or_method_target(call)
                .map(|target| self.canonical_target(target))
                .filter(|target| self.policy.is_player_lookup(target))
            && self.call_result_fact(call) == ValueFact::ServerPlayer
            && call_or_method_arguments(call)
                .first()
                .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource)
        {
            self.guards.source_player = Some(SourcePlayer {
                name: name.to_owned(),
                lookup,
            });
        }
        if let Some(item) = self.catalog_item_lookup(expression) {
            self.guards.payment.catalog_price = Some((name.to_owned(), item));
        }
    }

    fn catalog_item_lookup(&self, expression: &Expression) -> Option<String> {
        let Expression::Var(Var::Expression(variable)) = expression else {
            return None;
        };
        let Prefix::Name(root) = variable.prefix() else {
            return None;
        };
        let root = root.token().to_string();
        if !self.is_server_config_root(&root)
            || !matches!(
                self.fact(expression),
                ValueFact::ServerDerived | ValueFact::ServerConfigured
            )
        {
            return None;
        }
        // `<config root>.<table>[item]`, with one or more static fields naming
        // a server configuration table that the handler has not rebound.
        let suffixes = variable.suffixes().collect::<Vec<_>>();
        let (
            Some(Suffix::Index(full_moon::ast::Index::Brackets {
                expression: item, ..
            })),
            fields,
        ) = (
            suffixes.last(),
            &suffixes[..suffixes.len().saturating_sub(1)],
        )
        else {
            return None;
        };
        let mut table = root;
        for field in fields {
            let Suffix::Index(full_moon::ast::Index::Dot { name, .. }) = field else {
                return None;
            };
            table.push('.');
            table.push_str(&name.token().to_string());
            if self
                .facts
                .get(&table)
                .is_some_and(|fact| *fact != ValueFact::ServerDerived)
            {
                return None;
            }
        }
        if fields.is_empty() {
            return None;
        }
        let Expression::Var(Var::Name(item)) = item else {
            return None;
        };
        let item = item.token().to_string();
        (self.facts.get(&item) == Some(&ValueFact::ClientControlled)).then_some(item)
    }

    fn analyze_optional_loop(&mut self, block: &Block) {
        let entry_facts = self.facts.clone();
        let entry_guards = self.guards.clone();
        let entry_rebound_tables = self.rebound_table_paths.clone();
        let entry_definitely_rebound = self.definitely_rebound_paths.clone();
        self.analyze_block(block);
        if !self.terminated {
            self.facts = join_branch_facts(&[
                (entry_facts, entry_guards.clone()),
                (self.facts.clone(), self.guards.clone()),
            ]);
            self.guards = entry_guards.join(&self.guards);
            self.definitely_rebound_paths = entry_definitely_rebound;
        } else {
            self.facts = entry_facts;
            self.guards = entry_guards;
            self.rebound_table_paths = entry_rebound_tables;
            self.definitely_rebound_paths = entry_definitely_rebound;
            self.terminated = false;
        }
    }

    fn bind_assignment(&mut self, assignment: &Assignment) {
        let values = assignment
            .expressions()
            .iter()
            .map(|expression| {
                self.inspect_expression_calls(expression);
                self.fact(expression)
            })
            .collect::<Vec<_>>();
        let fields = assignment
            .expressions()
            .iter()
            .map(|expression| self.table_field_facts(expression))
            .collect::<Vec<_>>();
        for (index, variable) in assignment.variables().iter().enumerate() {
            let fact = values.get(index).copied().unwrap_or(ValueFact::Unknown);
            let definitely_replaces_native = assignment
                .expressions()
                .iter()
                .nth(index)
                .is_none_or(Self::is_definite_non_native_value);
            if let Var::Expression(variable) = variable
                && let Some(slot) = self.source_indexed_slot(variable)
            {
                if self.guards.cooldown_written_table.as_deref() == Some(slot.as_str()) {
                    self.guards.cooldown_written_table = None;
                }
                if assignment
                    .expressions()
                    .iter()
                    .nth(index)
                    .is_some_and(|value| self.is_future_timer_write(value))
                {
                    self.guards.cooldown_written_table = Some(slot);
                }
            }
            match variable {
                Var::Name(name) => {
                    let name = name.token().to_string();
                    if self.is_shadowed_root(&name) {
                        self.forget_definite_rebound(&name);
                    } else {
                        if definitely_replaces_native {
                            self.definitely_rebound_paths.insert(name.clone());
                        } else {
                            self.forget_definite_rebound(&name);
                        }
                    }
                    self.bind(name.clone(), fact);
                    if let Some(expression) = assignment.expressions().iter().nth(index) {
                        self.record_purchase_binding(&name, expression);
                        self.record_player_view(&name, expression);
                        self.record_count_local(&name, expression);
                    }
                    if let Some(fields) = fields.get(index) {
                        self.bind_table_fields(&name, fields);
                    }
                }
                Var::Expression(expression) => {
                    if variable_root_name(expression).as_deref() == self.guards.source_player_name()
                    {
                        self.guards.source_player = None;
                    }
                    if let Some(path) = static_field_path(expression) {
                        self.record_field_rebound(&path, definitely_replaces_native);
                        self.facts.insert(path, fact);
                    } else if let Some(root) = variable_root_name(expression) {
                        self.record_player_view_write(&root);
                        self.invalidate_count_local(&root);
                        let aggregate =
                            self.facts.get(&root).copied().unwrap_or(ValueFact::Unknown);
                        self.facts.insert(root, aggregate.join(fact));
                    }
                }
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    fn bind_function_declaration(&mut self, function: &FunctionDeclaration) {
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
            self.record_field_rebound(&target, true);
            self.facts.insert(target, ValueFact::Unknown);
        } else {
            if !self.is_shadowed_root(&target) {
                self.definitely_rebound_paths.insert(target.clone());
            }
            self.bind(target, ValueFact::Unknown);
        }
    }

    fn record_field_rebound(&mut self, path: &str, definitely_replaces_native: bool) {
        let environment_target = ["_G", "_ENV"].into_iter().find_map(|root| {
            path.strip_prefix(&format!("{root}."))
                .filter(|_| !self.is_shadowed_root(root))
                .map(|target| (root, target.to_owned()))
        });
        let environment_may_be_native = environment_target
            .as_ref()
            .is_some_and(|(root, _)| !self.is_definitely_rebound_target(root));
        let environment_must_be_native = environment_target
            .as_ref()
            .is_some_and(|(root, _)| !self.is_rebound_target(root));
        self.invalidate_cooldown_path(path);
        self.record_player_view_write(path);
        self.invalidate_count_local(path);
        let root = path.split('.').next().unwrap_or(path);
        if self
            .local_scopes
            .iter()
            .any(|scope| scope.contains_key(root))
            || self.parameter_names.contains(root)
        {
            if self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
            {
                if definitely_replaces_native {
                    self.definitely_rebound_paths.insert(path.to_owned());
                } else {
                    self.forget_definite_rebound(path);
                }
            }
            return;
        }
        self.rebound_table_paths.insert(path.to_owned());
        if definitely_replaces_native {
            self.definitely_rebound_paths.insert(path.to_owned());
        } else {
            self.forget_definite_rebound(path);
        }
        if let Some((_, target)) = environment_target {
            if environment_may_be_native {
                self.rebound_table_paths.insert(target.clone());
            }
            if environment_must_be_native && definitely_replaces_native {
                self.definitely_rebound_paths.insert(target);
            } else if !definitely_replaces_native {
                self.forget_definite_rebound(&target);
            }
        }
    }

    fn is_definite_non_native_value(expression: &Expression) -> bool {
        match expression {
            Expression::Function(_)
            | Expression::TableConstructor(_)
            | Expression::Number(_)
            | Expression::String(_) => true,
            Expression::Symbol(token) => {
                matches!(token.token().to_string().as_str(), "nil" | "true" | "false")
            }
            Expression::Parentheses { expression, .. } => {
                Self::is_definite_non_native_value(expression)
            }
            _ => false,
        }
    }

    fn forget_definite_rebound(&mut self, path: &str) {
        let prefix = format!("{path}.");
        self.definitely_rebound_paths.retain(|known| {
            known != path && !known.starts_with(&prefix) && !path.starts_with(&format!("{known}."))
        });
    }

    fn is_future_timer_write(&self, value: &Expression) -> bool {
        match value {
            Expression::Parentheses { expression, .. } => self.is_future_timer_write(expression),
            Expression::BinaryOperator {
                lhs,
                binop: BinOp::Plus(_),
                rhs,
            } => {
                (self.is_timer_value(lhs)
                    && static_number(rhs).is_some_and(|delay| delay.is_finite() && delay > 0.0))
                    || (self.is_timer_value(rhs)
                        && static_number(lhs).is_some_and(|delay| delay.is_finite() && delay > 0.0))
            }
            _ => false,
        }
    }

    fn is_timer_value(&self, expression: &Expression) -> bool {
        match expression {
            Expression::Parentheses { expression, .. } => self.is_timer_value(expression),
            Expression::FunctionCall(call) => self.call_result_fact(call) == ValueFact::ServerTimer,
            Expression::Var(Var::Name(_)) => self.fact(expression) == ValueFact::ServerTimer,
            _ => false,
        }
    }

    fn inspect_expression_calls(&mut self, expression: &Expression) {
        match expression {
            Expression::FunctionCall(call) => self.inspect_call_tree(call),
            Expression::Var(Var::Expression(variable)) => {
                if let Prefix::Expression(prefix) = variable.prefix() {
                    self.inspect_expression_calls(prefix);
                }
                for suffix in variable.suffixes() {
                    self.inspect_suffix_calls(suffix);
                }
            }
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => {
                self.inspect_expression_calls(expression);
            }
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.inspect_expression_calls(lhs);
                self.inspect_expression_calls(rhs);
            }
            Expression::TableConstructor(table) => self.inspect_table_calls(table),
            _ => {}
        }
    }

    fn inspect_table_calls(&mut self, table: &full_moon::ast::TableConstructor) {
        for field in table.fields() {
            match field {
                Field::ExpressionKey { key, value, .. } => {
                    self.inspect_expression_calls(key);
                    self.inspect_expression_calls(value);
                }
                Field::NameKey { value, .. } | Field::NoKey(value) => {
                    self.inspect_expression_calls(value);
                }
                _ => {}
            }
        }
    }

    fn inspect_suffix_calls(&mut self, suffix: &Suffix) {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                self.inspect_expression_calls(expression);
            }
            Suffix::Call(Call::AnonymousCall(args)) => self.inspect_arg_calls(args),
            Suffix::Call(Call::MethodCall(method)) => self.inspect_arg_calls(method.args()),
            _ => {}
        }
    }

    fn inspect_arg_calls(&mut self, args: &FunctionArgs) {
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                for argument in arguments {
                    self.inspect_expression_calls(argument);
                }
            }
            FunctionArgs::TableConstructor(table) => self.inspect_table_calls(table),
            _ => {}
        }
    }

    fn inspect_call_tree(&mut self, call: &FunctionCall) {
        if let Prefix::Expression(prefix) = call.prefix() {
            self.inspect_expression_calls(prefix);
        }
        for suffix in call.suffixes() {
            self.inspect_suffix_calls(suffix);
        }
        self.inspect_function_call(call);
    }

    fn analyze_if(&mut self, statement: &If) {
        let entry_facts = self.facts.clone();
        let entry_guards = self.guards.clone();
        let entry_rebound_tables = self.rebound_table_paths.clone();
        let entry_definitely_rebound = self.definitely_rebound_paths.clone();
        let mut outcomes = Vec::new();
        let mut rebound_outcomes = Vec::new();
        let mut definite_outcomes = Vec::new();
        let mut may_reach_next = true;
        let mut remaining_guards = entry_guards.clone();
        let branches = std::iter::once((statement.condition(), statement.block())).chain(
            statement
                .else_if()
                .into_iter()
                .flatten()
                .map(|branch| (branch.condition(), branch.block())),
        );
        for (condition, block) in branches {
            if !may_reach_next {
                break;
            }
            self.facts = entry_facts.clone();
            self.guards = remaining_guards.clone();
            self.rebound_table_paths = entry_rebound_tables.clone();
            self.definitely_rebound_paths = entry_definitely_rebound.clone();
            self.terminated = false;
            self.inspect_expression_calls(condition);
            let truth = static_truth(condition);
            if truth != Some(false) {
                self.record_condition_guard(condition, true);
                self.analyze_block(block);
                if !self.terminated && !block_returns(block) {
                    outcomes.push((self.facts.clone(), self.guards.clone()));
                    rebound_outcomes.push(self.rebound_table_paths.clone());
                    definite_outcomes.push(self.definitely_rebound_paths.clone());
                }
            }
            if truth == Some(true) {
                may_reach_next = false;
            } else {
                self.facts = entry_facts.clone();
                self.guards = remaining_guards.clone();
                self.rebound_table_paths = entry_rebound_tables.clone();
                self.definitely_rebound_paths = entry_definitely_rebound.clone();
                self.record_condition_guard(condition, false);
                remaining_guards = self.guards.clone();
            }
        }

        self.facts = entry_facts;
        self.guards = remaining_guards;
        self.rebound_table_paths = entry_rebound_tables;
        self.definitely_rebound_paths = entry_definitely_rebound;
        self.terminated = false;
        if may_reach_next && let Some(else_block) = statement.else_block() {
            self.analyze_block(else_block);
            if !self.terminated && !block_returns(else_block) {
                outcomes.push((self.facts.clone(), self.guards.clone()));
                rebound_outcomes.push(self.rebound_table_paths.clone());
                definite_outcomes.push(self.definitely_rebound_paths.clone());
            }
        } else if may_reach_next {
            if block_returns(statement.block())
                && statement.else_if().is_none()
                && static_truth(statement.condition()) != Some(false)
            {
                self.mark_bounded_client_values(statement.condition());
            }
            outcomes.push((self.facts.clone(), self.guards.clone()));
            rebound_outcomes.push(self.rebound_table_paths.clone());
            definite_outcomes.push(self.definitely_rebound_paths.clone());
        }
        if outcomes.is_empty() {
            self.terminated = true;
            return;
        }
        self.facts = join_branch_facts(&outcomes);
        self.rebound_table_paths = rebound_outcomes.into_iter().flatten().collect();
        self.definitely_rebound_paths = definite_outcomes
            .into_iter()
            .reduce(Self::intersect_rebound_paths)
            .unwrap_or_default();
        self.terminated = false;
        self.guards = outcomes
            .iter()
            .map(|(_, guards)| guards.clone())
            .reduce(|left, right| left.join(&right))
            .unwrap_or(entry_guards);
    }

    fn inspect_function_call(&mut self, call: &FunctionCall) {
        let Some(target) = call_or_method_target(call) else {
            // Bracket-indexed targets such as `exports['oxmysql']:query` are
            // never helpers, but can still be configured sinks.
            self.inspect_sink(call);
            return;
        };
        if self.is_shadowed_root(&target) {
            return;
        }
        let Some(helper) = self.helpers.get(&target).cloned() else {
            self.inspect_sink(call);
            return;
        };
        if self.active_helpers.len() >= 8 || !self.active_helpers.insert(target.clone()) {
            return;
        }

        let argument_facts = call_or_method_arguments(call)
            .iter()
            .map(|argument| self.fact(argument))
            .collect::<Vec<_>>();
        let local_rebounds = self
            .definitely_rebound_paths
            .iter()
            .filter(|path| self.is_local_path(path))
            .cloned()
            .collect::<HashSet<_>>();
        let mut helper_rebounds = self
            .definitely_rebound_paths
            .iter()
            .filter(|path| !self.is_local_path(path))
            .cloned()
            .collect::<HashSet<_>>();
        let mut restored_roots = HashSet::new();
        for scope in &self.local_rebound_scopes {
            for (root, saved) in scope {
                if restored_roots.insert(root) {
                    helper_rebounds.extend(saved.iter().cloned());
                }
            }
        }
        let mut child = Self {
            path: self.path,
            policy: self.policy,
            cooldowns: self.cooldowns,
            resource_name: self.resource_name,
            facts: self.facts.clone(),
            parameter_names: helper
                .parameters()
                .iter()
                .filter_map(|parameter| match parameter {
                    full_moon::ast::Parameter::Name(name) => Some(name.token().to_string()),
                    _ => None,
                })
                .collect(),
            local_scopes: Vec::new(),
            local_rebound_scopes: Vec::new(),
            rebound_table_paths: self.rebound_table_paths.clone(),
            definitely_rebound_paths: helper_rebounds,
            helpers: self.helpers,
            core_aliases: self.core_aliases,
            active_helpers: self.active_helpers.clone(),
            guards: self.guards.clone(),
            terminated: false,
            findings: Vec::new(),
        };
        for (parameter, fact) in helper.parameters().iter().zip(argument_facts) {
            if let full_moon::ast::Parameter::Name(name) = parameter {
                child.bind(name.token().to_string(), fact);
            }
        }
        child.analyze_block(helper.block());
        self.rebound_table_paths = child.rebound_table_paths;
        let mut helper_rebounds = child.definitely_rebound_paths;
        let mut restored_roots = HashSet::new();
        for scope in &mut self.local_rebound_scopes {
            for (root, saved) in scope {
                if restored_roots.insert(root.clone()) {
                    let prefix = format!("{root}.");
                    *saved = helper_rebounds
                        .iter()
                        .filter(|path| *path == root || path.starts_with(&prefix))
                        .cloned()
                        .collect();
                    helper_rebounds.retain(|path| path != root && !path.starts_with(&prefix));
                }
            }
        }
        self.definitely_rebound_paths = helper_rebounds;
        self.definitely_rebound_paths.extend(local_rebounds);
        self.findings.extend(child.findings);
        self.active_helpers.remove(&target);
    }
}
