//! Path-sensitive analysis of each network event handler: tracks which
//! values the client controls and what the current path has proven, and
//! reports client data or unguarded grants that reach a sink.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    rc::Rc,
};

use full_moon::ast::{
    Assignment, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall,
    FunctionDeclaration, If, LastStmt, LocalAssignment, Prefix, Stmt, Suffix, Var,
};
use full_moon::node::Node;

use crate::analysis::{Finding, lua::constant_string};

use super::model::{
    EventModel, GlobalFunction, GlobalFunctions, Handler, ParameterTrust, module_local_prefix,
    own_export_key,
};
use crate::policy::{CooldownSpec, Policy};

mod cooldowns;
mod counts;
mod cross_event;
mod guards;
mod payment;
mod player_views;
mod scopes;
mod sinks;
mod sql_writes;
mod state;
mod state_bags;
mod syntax;
mod validation;
use cooldowns::{cooldown_slot, elapsed_cooldown};
use state::{Guards, ValueFact, join_branch_facts};
use syntax::{
    block_may_yield, block_returns, call_or_method_arguments, call_or_method_target,
    numeric_for_runs, policy_call_target, static_field_path, static_number, static_truth,
    variable_root_name, without_parentheses,
};

pub(super) fn analyze(model: &EventModel, policy: &Policy, resource_name: &str) -> Vec<Finding> {
    // A local-only handler runs as a function of whoever triggers its event.
    let mut local_events = HashMap::<String, Vec<GlobalFunction>>::new();
    for handler in model.local_handlers() {
        local_events
            .entry(handler.event_name.clone())
            .or_default()
            .push(GlobalFunction {
                body: handler.body.clone(),
                helpers: handler.helpers.clone(),
                core_aliases: handler.core_aliases.clone(),
                local_names: handler.local_names.clone(),
                path: handler.path.clone(),
                conditional: false,
                alternatives: Vec::new(),
            });
    }
    let shared = Rc::new(cross_event::SharedState::default());
    let mut findings = model
        .handlers()
        .iter()
        .flat_map(|handler| {
            let mut visitor = FlowVisitor::new(
                &handler.path,
                handler,
                policy,
                resource_name,
                &local_events,
                Rc::clone(&shared),
            );
            visitor.analyze_block(handler.body.block());
            if !visitor.terminated {
                visitor.end_state_path();
            }
            visitor.findings
        })
        .collect::<Vec<_>>();
    for (path, line, column) in shared.stale_source_reads.borrow().iter() {
        findings.push(Finding {
            rule_id: super::RULE_ID,
            severity: crate::analysis::Severity::Medium,
            message: "[stale-source] `source` is read after the handler may have yielded (Wait, an await, or a deferred callback), when another event may have changed it to a different player. Copy it to a local, as `local src = source`, at the start of the handler.".to_owned(),
            location: crate::analysis::Location {
                path: path.clone(),
                line: *line,
                column: *column,
                end_line: None,
                end_column: None,
            },
        });
    }
    findings.extend(shared.settle_awaiting_rewards());
    findings.extend(shared.unprotected_rewards(model.state_tables()));
    findings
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
    /// File locals that hide global functions of the same name.
    local_names: &'a HashSet<String>,
    globals: &'a GlobalFunctions,
    /// The local-only handlers of the resource, by event name.
    local_events: &'a HashMap<String, Vec<GlobalFunction>>,
    active_helpers: HashSet<String>,
    guards: Guards,
    terminated: bool,
    findings: Vec<Finding>,
    /// The join of the values a followed helper returns on the paths
    /// analyzed so far; `None` in a handler or before any return.
    return_fact: Option<ValueFact>,
    /// The value returned by each followed same-file helper call, keyed by
    /// the address of the call node.
    helper_results: HashMap<usize, ValueFact>,
    /// When a helper is analyzed as a predicate, its returns.
    helper_returns: Option<Vec<ReturnPoint>>,
    /// The fact of the parameters of a function passed to the call being
    /// inspected, keyed by the address of the function expression; `None`
    /// for a handler the call registers, which is analyzed on its own.
    closure_parameters: HashMap<usize, Option<(ValueFact, bool)>>,
    /// What the analyses of all handlers of the resource share.
    shared: Rc<cross_event::SharedState>,
    /// Whether this visitor analyzes a handler itself, where a `return`
    /// ends the event, rather than a function it calls.
    is_root: bool,
    /// Functions declared as locals of the code being analyzed, as `pay`
    /// after `local function pay() ... end`, while the name holds them.
    local_functions: HashMap<String, Rc<FunctionBody>>,
}

impl<'a> FlowVisitor<'a> {
    fn new(
        path: &'a Path,
        handler: &'a Handler,
        policy: &'a Policy,
        resource_name: &'a str,
        local_events: &'a HashMap<String, Vec<GlobalFunction>>,
        shared: Rc<cross_event::SharedState>,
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
            local_names: &handler.local_names,
            globals: &handler.globals,
            local_events,
            active_helpers: HashSet::new(),
            guards: Guards {
                // `restricted` makes FiveM check the ACE `command.<name>`
                // before the handler runs.
                authorization: handler.restricted_command,
                ace_privilege: handler.restricted_command,
                ..Guards::default()
            },
            terminated: false,
            findings: Vec::new(),
            return_fact: None,
            helper_results: HashMap::new(),
            helper_returns: None,
            closure_parameters: HashMap::new(),
            shared,
            is_root: true,
            local_functions: HashMap::new(),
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
                    _ => ValueFact::ServerDerived,
                })
                .fold(ValueFact::ServerDerived, ValueFact::join),
            Expression::FunctionCall(call) => self.call_result_fact(call),
            // The varargs of the function being analyzed.
            Expression::Symbol(token) if token.token().to_string() == "..." => {
                self.facts.get("...").copied().unwrap_or(ValueFact::Unknown)
            }
            Expression::Number(_) | Expression::String(_) | Expression::Symbol(_) => {
                ValueFact::ServerDerived
            }
            _ => ValueFact::Unknown,
        }
    }

    /// Whether this read of the global `source` comes after the handler may
    /// have yielded; such a read is recorded.
    fn reads_stale_source(&self, token: &full_moon::tokenizer::TokenReference) -> bool {
        let Some(yielded_at) = self.guards.yielded_at else {
            return false;
        };
        let position = token.token().start_position();
        let read_at = (position.line(), position.character());
        if read_at <= yielded_at
            || self.facts.get("source") != Some(&ValueFact::TrustedSource)
            || self.parameter_names.contains("source")
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key("source"))
        {
            return false;
        }
        self.shared.stale_source_reads.borrow_mut().insert((
            self.path.to_path_buf(),
            read_at.0,
            read_at.1,
        ));
        true
    }

    /// Notes that the handler may yield at the end of `call`: `Wait`,
    /// `Citizen.Await`, a `.await` call such as `MySQL.query.await`, a call
    /// a policy declares yielding, or a client reply the call returns,
    /// which it must wait for.
    fn record_yield(&mut self, call: &FunctionCall) {
        let Some(target) = call_or_method_target(call).or_else(|| policy_call_target(call)) else {
            return;
        };
        if self.is_shadowed_root(&target) || self.is_definitely_rebound_target(&target) {
            return;
        }
        let canonical = self.canonical_target(target.clone());
        let policy_target = policy_call_target(call)
            .map(|target| self.canonical_target(target))
            .unwrap_or_else(|| canonical.clone());
        let yields = matches!(target.as_str(), "Wait" | "Citizen.Wait" | "Citizen.Await")
            || target.ends_with(".await")
            || [&canonical, &policy_target].into_iter().any(|target| {
                self.policy.is_yielding_call(target)
                    || self
                        .policy
                        .client_reply(target)
                        .is_some_and(|reply| reply.callback.is_none())
            });
        if !yields {
            return;
        }
        let end = call.end_position().unwrap_or_default();
        self.mark_yield((end.line(), end.character()));
    }

    fn mark_yield(&mut self, at: (usize, usize)) {
        // Another event may pass the same check while this one waits, so
        // an entry checked before a yield is consumed too late.
        if self.guards.state_consumed.is_none() {
            self.guards.state_token = None;
        }
        self.end_state_path();
        self.guards.yielded_at = Some(self.guards.yielded_at.map_or(at, |known| known.min(at)));
    }

    /// Whether a loop body may yield, so that a later iteration runs after
    /// the yield of an earlier one.
    fn loop_yields(&self, block: &Block) -> bool {
        block_may_yield(block)
    }

    /// Marks a yield at the start of a loop whose body may yield: every
    /// read inside it may run after one.
    fn mark_statement_yield(&mut self, statement: &impl Node) {
        let start = statement.start_position().unwrap_or_default();
        self.mark_yield((start.line(), start.character()));
    }

    /// Whether code at `position` runs after the handler may have yielded.
    fn yielded_before(&self, position: Option<full_moon::tokenizer::Position>) -> bool {
        let position = position.unwrap_or_default();
        self.guards
            .yielded_at
            .is_some_and(|at| (position.line(), position.character()) > at)
    }

    fn variable_fact(&self, variable: &Var) -> ValueFact {
        match variable {
            Var::Name(token) => {
                let name = token.token().to_string();
                if name == "source" && self.reads_stale_source(token) {
                    return ValueFact::ServerDerived;
                }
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
        if let Some(fact) = self.helper_results.get(&call_key(call)) {
            return *fact;
        }
        if target
            .as_deref()
            .is_some_and(|target| self.policy.client_reply(target).is_some())
        {
            return ValueFact::ClientControlled;
        }
        let arguments = call_or_method_arguments(call);
        match target.as_deref() {
            Some("GetGameTimer" | "os.time") if arguments.is_empty() => ValueFact::ServerTimer,
            // The server tracks which client owns an entity, whichever
            // entity the client named.
            Some("NetworkGetEntityOwner") => ValueFact::ServerDerived,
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
            Some(outer @ ("math.min" | "math.max"))
                if let Some(fact) = self.clamped_client_value(outer, &arguments) =>
            {
                fact
            }
            Some(target) if let Some(fact) = self.clamp_result(target, &arguments) => fact,
            _ => {
                // A call the flow does not model may return a value derived
                // from its arguments, so client data passed to it stays
                // client data, as in `math.floor(amount)`.
                let joined = arguments
                    .iter()
                    .map(|argument| self.fact(argument))
                    .fold(ValueFact::ServerDerived, ValueFact::join);
                if joined.is_client_influenced() {
                    joined
                } else {
                    ValueFact::Unknown
                }
            }
        }
    }

    /// `math.max(lo, math.min(value, hi))` or `math.min(hi, math.max(value,
    /// lo))` with static bounds `lo <= hi` keeps a client value in range.
    /// Lua's `math.min` and `math.max` return NaN only when NaN is their
    /// first argument, so the client value may not be the first argument of
    /// the inner call when the inner call is the first argument of the outer
    /// one.
    fn clamped_client_value(&self, outer: &str, arguments: &[&Expression]) -> Option<ValueFact> {
        let inner_target = if outer == "math.min" {
            "math.max"
        } else {
            "math.min"
        };
        let [first, second] = arguments else {
            return None;
        };
        let (outer_bound, inner, inner_first) = match (static_number(first), static_number(second))
        {
            (Some(bound), None) => (bound, *second, false),
            (None, Some(bound)) => (bound, *first, true),
            _ => return None,
        };
        let Expression::FunctionCall(inner) = without_parentheses(inner) else {
            return None;
        };
        if call_or_method_target(inner).as_deref() != Some(inner_target)
            || self.is_shadowed_root("math")
            || self.is_rebound_target(inner_target)
        {
            return None;
        }
        let [inner_left, inner_right] = call_or_method_arguments(inner)[..] else {
            return None;
        };
        let (inner_bound, value, value_first) =
            match (static_number(inner_left), static_number(inner_right)) {
                (Some(bound), None) => (bound, inner_right, false),
                (None, Some(bound)) => (bound, inner_left, true),
                _ => return None,
            };
        let (low, high) = if outer == "math.max" {
            (outer_bound, inner_bound)
        } else {
            (inner_bound, outer_bound)
        };
        let fact = self.fact(value);
        (fact.is_client_influenced()
            && low.is_finite()
            && high.is_finite()
            && low <= high
            && !(value_first && inner_first))
            .then_some(ValueFact::Bounded)
    }

    fn bind(&mut self, name: String, fact: ValueFact) {
        self.invalidate_purchase_name(&name);
        self.guards.state_entry_locals.remove(&name);
        self.guards.state_bag_locals.remove(&name);
        self.guards.number_locals.remove(&name);
        self.local_functions.remove(&name);
        self.invalidate_player_views(&name);
        self.invalidate_count_local(&name);
        self.guards.distance_locals.remove(&name);
        self.forget_entity_local(&name);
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
    pub(super) fn is_server_config_root(&self, name: &str) -> bool {
        self.policy.is_server_config_root(name, self.resource_name) && !self.is_shadowed_root(name)
    }
}

impl<'a> FlowVisitor<'a> {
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
                    let name = function.name().token().to_string();
                    self.bind_local(name.clone(), ValueFact::Unknown);
                    self.local_functions
                        .insert(name, Rc::new(function.body().clone()));
                }
                Stmt::FunctionCall(call) => {
                    self.inspect_call_tree(call);
                    self.observe_cooldown_arm(call);
                    self.apply_stopping_call(call);
                }
                Stmt::If(statement) => self.analyze_if(statement),
                Stmt::Do(statement) => self.analyze_block(statement.block()),
                Stmt::GenericFor(statement) if self.loop_yields(statement.block()) => {
                    self.mark_statement_yield(statement);
                    self.analyze_block(statement.block());
                }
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
                Stmt::NumericFor(statement) if self.loop_yields(statement.block()) => {
                    self.mark_statement_yield(statement);
                    self.analyze_block(statement.block());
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
                Stmt::Repeat(statement) => {
                    if self.loop_yields(statement.block()) {
                        self.mark_statement_yield(statement);
                    }
                    self.analyze_block(statement.block());
                }
                Stmt::While(statement) => {
                    if self.loop_yields(statement.block()) {
                        self.mark_statement_yield(statement);
                    }
                    self.inspect_expression_calls(statement.condition());
                    match static_truth(statement.condition()) {
                        Some(true) => self.analyze_block(statement.block()),
                        None => self.analyze_optional_loop(statement.block()),
                        Some(false) => {}
                    }
                }
                _ => {}
            }
        }
        if !self.terminated
            && let Some(LastStmt::Return(statement)) = block.last_stmt()
        {
            for expression in statement.returns() {
                self.inspect_expression_calls(expression);
            }
            // A helper's value is its first return value; `return` alone
            // returns nil.
            let fact = statement
                .returns()
                .iter()
                .next()
                .map_or(ValueFact::ServerDerived, |expression| self.fact(expression));
            self.return_fact = Some(self.return_fact.map_or(fact, |known| known.join(fact)));
            if self.helper_returns.is_some() {
                let point = self.return_point(statement.returns().iter().next().cloned());
                if let Some(points) = &mut self.helper_returns {
                    points.push(point);
                }
            }
            if self.is_root {
                self.end_state_path();
            }
            self.terminated = true;
        }
        self.exit_scope();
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
                Self::assigned_fact(assignment.expressions(), &values, index),
            );
            if let Some(expression) = assignment.expressions().iter().nth(index) {
                self.record_purchase_binding(&name, expression);
                self.record_player_view(&name, expression);
                self.record_count_local(&name, expression);
                self.record_distance_local(&name, expression);
                self.record_entity_local(&name, expression);
                self.record_state_entry_local(&name, expression);
                self.record_state_bag_local(&name, expression);
                if let Expression::Function(function) = without_parentheses(expression) {
                    self.local_functions
                        .insert(name.clone(), Rc::new(function.body().clone()));
                }
            }
            if let Some(fields) = fields.get(index) {
                self.bind_table_fields(&name, fields);
            }
        }
    }

    /// The fact of the `index`-th target of an assignment: the matching
    /// value, or, past the values, what a final call or `...` may supply.
    fn assigned_fact(
        expressions: &full_moon::ast::punctuated::Punctuated<Expression>,
        values: &[ValueFact],
        index: usize,
    ) -> ValueFact {
        if let Some(fact) = values.get(index) {
            return *fact;
        }
        match (expressions.iter().last(), values.last()) {
            (Some(Expression::Symbol(token)), Some(fact)) if token.token().to_string() == "..." => {
                *fact
            }
            (Some(Expression::FunctionCall(_)), Some(fact)) if fact.is_client_influenced() => *fact,
            (None, _) => ValueFact::ServerDerived,
            _ => ValueFact::Unknown,
        }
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
            self.inspect_state_bag_assignment(variable, assignment.expressions().iter().nth(index));
            self.observe_state_write(variable, assignment.expressions().iter().nth(index));
            let fact = Self::assigned_fact(assignment.expressions(), &values, index);
            let definitely_replaces_native = assignment
                .expressions()
                .iter()
                .nth(index)
                .is_none_or(Self::is_definite_non_native_value);
            if let Var::Expression(variable) = variable
                && let Some(slot) = self.source_indexed_slot(variable)
            {
                if self
                    .guards
                    .cooldown_written_table
                    .as_deref()
                    .is_some_and(|written| cooldown_slot(written) == slot)
                {
                    self.guards.cooldown_written_table = None;
                }
                match assignment.expressions().iter().nth(index) {
                    Some(value) if self.is_future_timer_write(value) => {
                        self.guards.cooldown_written_table = Some(slot);
                    }
                    Some(value) if self.is_timer_value(value) => {
                        self.guards.cooldown_written_table = Some(elapsed_cooldown(&slot));
                    }
                    _ => {}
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
                        self.record_distance_local(&name, expression);
                        self.record_entity_local(&name, expression);
                        self.record_state_bag_local(&name, expression);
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
                        self.guards.distance_locals.remove(&root);
                        let aggregate =
                            self.facts.get(&root).copied().unwrap_or(ValueFact::Unknown);
                        self.facts.insert(root, aggregate.join(fact));
                    }
                }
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
            Expression::Function(function) => {
                let parameters = self
                    .closure_parameters
                    .get(&expression_key(expression))
                    .copied()
                    .unwrap_or(Some((ValueFact::Unknown, false)));
                if let Some((fact, deferred)) = parameters {
                    let after_yield = deferred || self.yielded_before(expression.start_position());
                    self.inspect_closure(function.body(), fact, after_yield);
                }
            }
            // A local function passed by name to a call runs as the
            // function the call receives, with the values and guards of the
            // place it is passed.
            Expression::Var(Var::Name(name)) => {
                if let Some(Some((fact, deferred))) = self
                    .closure_parameters
                    .get(&expression_key(expression))
                    .copied()
                    && let Some(function) =
                        self.local_functions.get(&name.token().to_string()).cloned()
                {
                    let after_yield = deferred || self.yielded_before(expression.start_position());
                    self.inspect_closure(&function, fact, after_yield);
                }
            }
            _ => {}
        }
    }

    /// Analyzes a function written inside the handler, such as the callback
    /// of `MySQL.query(sql, params, function(rows) ... end)` or the body of
    /// `SetTimeout(ms, function() ... end)`. It sees the values and guards
    /// of the handler where it is written; its parameters have `parameters`,
    /// unknown unless a contract says what the call passes. Whatever it does
    /// stays inside it, since it may run later or not at all.
    fn inspect_closure(&mut self, body: &FunctionBody, parameters: ValueFact, after_yield: bool) {
        let mut child = Self {
            path: self.path,
            policy: self.policy,
            cooldowns: self.cooldowns,
            resource_name: self.resource_name,
            facts: self.facts.clone(),
            parameter_names: self.parameter_names.clone(),
            local_scopes: self.local_scopes.clone(),
            local_rebound_scopes: self.local_rebound_scopes.clone(),
            rebound_table_paths: self.rebound_table_paths.clone(),
            definitely_rebound_paths: self.definitely_rebound_paths.clone(),
            helpers: self.helpers,
            core_aliases: self.core_aliases,
            local_names: self.local_names,
            globals: self.globals,
            local_events: self.local_events,
            active_helpers: self.active_helpers.clone(),
            guards: self.guards.clone(),
            terminated: false,
            findings: Vec::new(),
            return_fact: None,
            helper_results: HashMap::new(),
            helper_returns: None,
            closure_parameters: HashMap::new(),
            shared: Rc::clone(&self.shared),
            is_root: false,
            local_functions: self.local_functions.clone(),
        };
        child.guards.yielded_at = after_yield.then_some((0, 0));
        child.local_scopes.push(HashMap::new());
        child.local_rebound_scopes.push(HashMap::new());
        for parameter in body.parameters() {
            let name = match parameter {
                full_moon::ast::Parameter::Name(name) => name.token().to_string(),
                _ => String::from("..."),
            };
            child.bind_local(name, parameters);
        }
        child.analyze_block(body.block());
        self.findings.extend(child.findings);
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
        self.classify_closure_arguments(call);
        if let Prefix::Expression(prefix) = call.prefix() {
            self.inspect_expression_calls(prefix);
        }
        for suffix in call.suffixes() {
            self.inspect_suffix_calls(suffix);
        }
        self.inspect_function_call(call);
        self.record_yield(call);
    }

    /// Records what the functions passed to `call` receive: a handler that
    /// a registration call registers is skipped, and the function a client
    /// reply contract names receives client data.
    fn classify_closure_arguments(&mut self, call: &FunctionCall) {
        let arguments = call_or_method_arguments(call);
        if !arguments
            .iter()
            .any(|argument| self.is_passed_function(argument))
        {
            return;
        }
        let target = call_or_method_target(call).map(|target| self.canonical_target(target));
        let registers = target.as_deref().is_some_and(|target| {
            matches!(
                target,
                "RegisterNetEvent" | "RegisterServerEvent" | "AddEventHandler" | "RegisterCommand"
            ) || self
                .policy
                .callbacks()
                .iter()
                .any(|spec| spec.target == target)
        });
        let reply_callback = target
            .as_deref()
            .filter(|target| !self.is_shadowed_root(target))
            .and_then(|target| self.policy.client_reply(target))
            .and_then(|spec| spec.callback)
            .map(|position| position.index());
        // A function a policy declares the call runs later, as a timer.
        let declared_deferred = target
            .as_deref()
            .filter(|target| !self.is_shadowed_root(target) && !self.is_rebound_target(target))
            .and_then(|target| self.policy.deferred_callback(target))
            .map(|spec| spec.callback.index());
        // Functions these calls run later, after the handler returns.
        let deferred = reply_callback.is_some()
            || target.as_deref().is_some_and(|target| {
                !self.is_shadowed_root(target)
                    && (matches!(
                        target,
                        "SetTimeout"
                            | "Citizen.SetTimeout"
                            | "CreateThread"
                            | "Citizen.CreateThread"
                            | "PerformHttpRequest"
                    ) || ((self.policy.sql_query(target).is_some()
                        || self.policy.sql_transaction(target).is_some())
                        && !target.ends_with(".await")))
            });
        for (index, argument) in arguments.iter().enumerate() {
            if !self.is_passed_function(argument) {
                continue;
            }
            let fact = if registers {
                None
            } else if reply_callback == Some(index) {
                Some((ValueFact::ClientControlled, true))
            } else if declared_deferred == Some(index) {
                Some((ValueFact::Unknown, true))
            } else {
                Some((ValueFact::Unknown, deferred))
            };
            self.closure_parameters
                .insert(expression_key(argument), fact);
        }
    }

    /// Whether a call argument is a function the flow can analyze where it
    /// is passed: one written there, or a local function passed by name.
    fn is_passed_function(&self, argument: &Expression) -> bool {
        match argument {
            Expression::Function(_) => true,
            Expression::Var(Var::Name(name)) => {
                self.local_functions.contains_key(&name.token().to_string())
            }
            _ => false,
        }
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
                self.mark_server_listed_keys(condition, true);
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
            if self.block_diverges(statement.block())
                && statement.else_if().is_none()
                && static_truth(statement.condition()) != Some(false)
            {
                self.mark_bounded_by_condition(statement.condition(), false);
                self.mark_server_listed_keys(statement.condition(), false);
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
        if self.inspect_state_bag_call(call) {
            return;
        }
        let arguments = call_or_method_arguments(call)
            .iter()
            .map(|argument| self.fact(argument))
            .collect::<Vec<_>>();
        let Some(target) = call_or_method_target(call) else {
            // Bracket-indexed targets such as `exports['oxmysql']:query` are
            // never helpers, but can still be configured sinks, or an export
            // of this resource.
            if let Some(name) = self.own_export_name(call)
                && let Some(export) = self.globals.get(&own_export_key(&name))
            {
                self.follow_function(call, format!("export {name}"), export, arguments, false);
                return;
            }
            self.inspect_sink(call);
            return;
        };
        if let Some(function) = self.local_functions.get(&target).cloned() {
            self.follow_helper(call, target, &function, None, arguments, false);
            return;
        }
        if self.is_shadowed_root(&target) {
            return;
        }
        if target == "TriggerEvent"
            && let Some(name) = call_or_method_arguments(call)
                .first()
                .and_then(|name| constant_string(name))
            && let Some(handlers) = self.local_events.get(&name)
        {
            for handler in handlers {
                let arguments = arguments.iter().skip(1).copied().collect();
                self.follow_function(call, format!("event {name}"), handler, arguments, true);
            }
            return;
        }
        let Some((helper, global)) = self.resolve_helper(&target, call) else {
            self.inspect_sink(call);
            return;
        };
        let conditional = global.is_some_and(|global| global.conditional);
        match global.filter(|global| !global.alternatives.is_empty()) {
            Some(global) => self.follow_alternatives(call, target, global, arguments),
            None => self.follow_helper(call, target, helper, global, arguments, false),
        }
        if conditional {
            // Without the branch that declared it, the name keeps what it
            // held before, such as a native sink.
            self.inspect_sink(call);
        }
    }

    /// The export `name` that `call` invokes on this resource, as
    /// `exports[GetCurrentResourceName()]:name(...)` or
    /// `exports.<this resource>:name(...)`, while `exports` is FiveM's.
    fn own_export_name(&self, call: &FunctionCall) -> Option<String> {
        let Prefix::Name(root) = call.prefix() else {
            return None;
        };
        if root.token().to_string() != "exports"
            || self.is_shadowed_root("exports")
            || self.local_names.contains("exports")
        {
            return None;
        }
        let suffixes = call.suffixes().collect::<Vec<_>>();
        let [Suffix::Index(index), Suffix::Call(Call::MethodCall(method))] = suffixes.as_slice()
        else {
            return None;
        };
        let names_this_resource = match index {
            full_moon::ast::Index::Dot { name, .. } => {
                name.token().to_string() == self.resource_name
            }
            full_moon::ast::Index::Brackets { expression, .. } => {
                constant_string(expression).is_some_and(|name| name == self.resource_name)
                    || matches!(
                        without_parentheses(expression),
                        Expression::FunctionCall(inner)
                            if call_or_method_target(inner).as_deref() == Some("GetCurrentResourceName")
                                && call_or_method_arguments(inner).is_empty()
                                && !self.is_shadowed_root("GetCurrentResourceName")
                    )
            }
            _ => false,
        };
        names_this_resource.then(|| method.name().token().to_string())
    }

    /// Follows a call into `function`: an export of this resource, or the
    /// local handler of an event triggered on the server, which runs at once
    /// with `source` naming no client.
    fn follow_function(
        &mut self,
        call: &FunctionCall,
        key: String,
        function: &'a GlobalFunction,
        arguments: Vec<ValueFact>,
        local_event: bool,
    ) {
        self.follow_helper(
            call,
            key,
            &function.body,
            Some(function),
            arguments,
            local_event,
        );
    }

    fn follow_helper(
        &mut self,
        call: &FunctionCall,
        target: String,
        helper: &FunctionBody,
        global: Option<&'a GlobalFunction>,
        arguments: Vec<ValueFact>,
        local_event: bool,
    ) {
        if self.active_helpers.len() >= MAX_HELPER_DEPTH
            || !self.active_helpers.insert(target.clone())
        {
            return;
        }

        let local_rebounds = self
            .definitely_rebound_paths
            .iter()
            .filter(|path| self.is_local_path(path))
            .cloned()
            .collect::<HashSet<_>>();
        let mut child = self.helper_visitor(helper, global, arguments, self.active_helpers.clone());
        child.guards.yielded_at = self.yielded_before(call.start_position()).then_some((0, 0));
        if local_event && !child.parameter_names.contains("source") {
            child
                .facts
                .insert(String::from("source"), ValueFact::ServerDerived);
        }
        child.helper_returns = Some(Vec::new());
        child.analyze_block(helper.block());
        // The caller continues after every return of the helper and after
        // its end; an error raised inside it ends the event instead.
        let mut exits = child
            .helper_returns
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|point| (point.facts, point.guards))
            .collect::<Vec<_>>();
        if !child.terminated {
            exits.push((child.facts.clone(), child.guards.clone()));
        }
        let helper_yielded = child.guards.yielded_at.is_some();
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
        // Falling off the end of the helper returns nil.
        let returned = if child.terminated {
            child.return_fact
        } else {
            Some(child.return_fact.map_or(ValueFact::ServerDerived, |fact| {
                fact.join(ValueFact::ServerDerived)
            }))
        };
        if let Some(fact) = returned {
            self.helper_results.insert(call_key(call), fact);
        }
        if helper_yielded {
            let end = call.end_position().unwrap_or_default();
            self.mark_yield((end.line(), end.character()));
        }
        // What holds at every exit of the helper holds for its caller: an
        // entry it cleared on each path, guards it proved, and parameters it
        // validated.
        if let Some(guards) = exits
            .iter()
            .map(|(_, guards)| guards.clone())
            .reduce(|left, right| left.join(&right))
        {
            let facts = join_branch_facts(&exits);
            self.guards.state_token = guards.state_token.clone();
            self.guards.state_consumed = guards.state_consumed.clone();
            self.guards.state_awaiting = guards.state_awaiting.clone();
            let proved = [guards.authorization, guards.ace_privilege, guards.distance];
            self.adopt_helper_validation(helper, &facts, proved, call);
        }
        self.active_helpers.remove(&target);
    }

    /// Follows a call into each definition a global name may hold, from the
    /// same state, and joins the outcomes as the arms of an `if` are.
    fn follow_alternatives(
        &mut self,
        call: &FunctionCall,
        target: String,
        global: &'a GlobalFunction,
        arguments: Vec<ValueFact>,
    ) {
        let entry = (
            self.facts.clone(),
            self.guards.clone(),
            self.rebound_table_paths.clone(),
            self.definitely_rebound_paths.clone(),
            self.local_rebound_scopes.clone(),
        );
        let mut outcomes = Vec::new();
        let mut rebound = Vec::new();
        let mut definite = Vec::new();
        let mut result: Option<ValueFact> = None;
        let mut known_result = true;
        for candidate in std::iter::once(global).chain(global.alternatives.iter()) {
            (
                self.facts,
                self.guards,
                self.rebound_table_paths,
                self.definitely_rebound_paths,
                self.local_rebound_scopes,
            ) = entry.clone();
            self.helper_results.remove(&call_key(call));
            self.follow_helper(
                call,
                target.clone(),
                &candidate.body,
                Some(candidate),
                arguments.clone(),
                false,
            );
            match self.helper_results.get(&call_key(call)) {
                Some(fact) => result = Some(result.map_or(*fact, |known| known.join(*fact))),
                None => known_result = false,
            }
            outcomes.push((self.facts.clone(), self.guards.clone()));
            rebound.push(self.rebound_table_paths.clone());
            definite.push(self.definitely_rebound_paths.clone());
        }
        self.local_rebound_scopes = entry.4;
        self.facts = join_branch_facts(&outcomes);
        self.rebound_table_paths = rebound.into_iter().flatten().collect();
        self.definitely_rebound_paths = definite
            .into_iter()
            .reduce(Self::intersect_rebound_paths)
            .unwrap_or_default();
        self.guards = outcomes
            .iter()
            .map(|(_, guards)| guards.clone())
            .reduce(|left, right| left.join(&right))
            .unwrap_or(entry.1);
        match result.filter(|_| known_result) {
            Some(fact) => {
                self.helper_results.insert(call_key(call), fact);
            }
            None => {
                self.helper_results.remove(&call_key(call));
            }
        }
    }

    /// The function a call target names: a same-file local function; for
    /// a bare name no file local hides, a global function of any server
    /// file, which runs with the locals of its own file; or a function of a
    /// module table, `T.f(...)` or the method `T:f(...)`, called the way it
    /// was declared, from a file-local `T` of this file or a global `T`.
    fn resolve_helper(
        &self,
        target: &str,
        call: &FunctionCall,
    ) -> Option<(&'a FunctionBody, Option<&'a GlobalFunction>)> {
        if let Some(helper) = self.helpers.get(target) {
            return Some((helper, None));
        }
        let global = match target.split_once('.') {
            None if self.local_names.contains(target) => return None,
            None => self.globals.get(target)?,
            Some((root, field)) => {
                let separator = if is_method_call(call) { ':' } else { '.' };
                let prefix = if self.local_names.contains(root) {
                    module_local_prefix(self.path, root)
                } else {
                    root.to_owned()
                };
                self.globals.get(&format!("{prefix}{separator}{field}"))?
            }
        };
        Some((&global.body, Some(global)))
    }

    /// The name of the parameter at `index` of the function `call` runs,
    /// when the flow can follow the call and the function never assigns
    /// or redeclares that parameter.
    fn callee_parameter(&self, call: &FunctionCall, index: usize) -> Option<String> {
        let target = call_or_method_target(call)?;
        let local_function = self.local_functions.get(&target).cloned();
        let helper = match &local_function {
            Some(function) => function.as_ref(),
            None if self.is_shadowed_root(&target) => return None,
            None => self.resolve_helper(&target, call)?.0,
        };
        let full_moon::ast::Parameter::Name(parameter) = helper.parameters().iter().nth(index)?
        else {
            return None;
        };
        let parameter = parameter.token().to_string();
        (!syntax::block_binds_name(helper.block(), &parameter)).then_some(parameter)
    }

    /// A visitor for the body of `helper` called by `call`, with its
    /// parameters bound to the facts of the call's arguments.
    fn helper_visitor(
        &self,
        helper: &FunctionBody,
        global: Option<&'a GlobalFunction>,
        argument_facts: Vec<ValueFact>,
        active_helpers: HashSet<String>,
    ) -> Self {
        let is_local_function = self
            .local_functions
            .values()
            .any(|function| std::ptr::eq(function.as_ref(), helper));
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
            path: global.map_or(self.path, |global| global.path.as_path()),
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
            helpers: global.map_or(self.helpers, |global| &global.helpers),
            core_aliases: global.map_or(self.core_aliases, |global| &global.core_aliases),
            local_names: global.map_or(self.local_names, |global| &global.local_names),
            globals: self.globals,
            local_events: self.local_events,
            active_helpers,
            guards: self.guards.clone(),
            terminated: false,
            findings: Vec::new(),
            return_fact: None,
            helper_results: HashMap::new(),
            helper_returns: None,
            closure_parameters: HashMap::new(),
            shared: Rc::clone(&self.shared),
            is_root: false,
            // A local function sees the local functions declared before it;
            // a function of a file sees none of the caller's.
            local_functions: if global.is_none() && is_local_function {
                self.local_functions.clone()
            } else {
                HashMap::new()
            },
        };
        let mut argument_facts = argument_facts.into_iter();
        for parameter in helper.parameters() {
            match parameter {
                full_moon::ast::Parameter::Name(name) => {
                    let fact = argument_facts.next().unwrap_or(ValueFact::ServerDerived);
                    child.bind(name.token().to_string(), fact);
                }
                // `...` holds the remaining arguments.
                full_moon::ast::Parameter::Ellipsis(_) => {
                    let fact = argument_facts
                        .by_ref()
                        .fold(ValueFact::ServerDerived, ValueFact::join);
                    child.bind(String::from("..."), fact);
                }
                _ => {}
            }
        }
        child
    }

    /// What `atom`, a call to a helper known to return a value with the
    /// given truthiness, proves: the value `find` gives for every return
    /// that may have that truthiness, read in the state at that return, if
    /// they all agree. `find` receives the returned expression, or `None`
    /// for nil. For `if not IsAdmin(source) then return end` with
    /// `function IsAdmin(src) return IsPlayerAceAllowed(src, 'admin') end`,
    /// the truthy return proves an ACE check.
    pub(super) fn helper_call_find<T: PartialEq>(
        &self,
        atom: &Expression,
        truth: bool,
        find: &dyn Fn(&Self, Option<&Expression>) -> Option<T>,
    ) -> Option<T> {
        let Expression::FunctionCall(call) = without_parentheses(atom) else {
            return None;
        };
        let target = call_or_method_target(call)?;
        let local_function = self.local_functions.get(&target).cloned();
        if (local_function.is_none() && self.is_shadowed_root(&target))
            || self.active_helpers.len() >= MAX_HELPER_DEPTH
            || self.active_helpers.contains(&target)
        {
            return None;
        }
        let (helper, global) = match &local_function {
            Some(function) => (function.as_ref(), None),
            None => self.resolve_helper(&target, call)?,
        };
        // A function declared in a branch may not be the one called, so it
        // proves no guard.
        if global.is_some_and(|global| global.conditional || !global.alternatives.is_empty()) {
            return None;
        }
        let mut active_helpers = self.active_helpers.clone();
        active_helpers.insert(target);
        let arguments = call_or_method_arguments(call)
            .iter()
            .map(|argument| self.fact(argument))
            .collect();
        let mut child = self.helper_visitor(helper, global, arguments, active_helpers);
        child.guards.yielded_at = self.yielded_before(call.start_position()).then_some((0, 0));
        child.helper_returns = Some(Vec::new());
        child.analyze_block(helper.block());
        let mut returns = child.helper_returns.take().unwrap_or_default();
        if !child.terminated {
            // Falling off the end returns nil.
            returns.push(child.return_point(None));
        }
        let mut found = None;
        for point in returns {
            let may_match = point
                .value
                .as_ref()
                .map_or(!truth, |value| static_truth(value) != Some(!truth));
            if !may_match {
                continue;
            }
            child.facts = point.facts;
            child.guards = point.guards;
            child.local_scopes = point.local_scopes;
            child.rebound_table_paths = point.rebound_table_paths;
            child.definitely_rebound_paths = point.definitely_rebound_paths;
            let value = find(&child, point.value.as_ref())?;
            if found.as_ref().is_some_and(|known| *known != value) {
                return None;
            }
            found = Some(value);
        }
        found
    }

    /// Whether `atom`, known to be truthy, is a helper call every truthy
    /// return of which proves the guard `prove` checks on a returned
    /// expression, or that the path to the return already holds.
    pub(super) fn helper_call_proves(
        &self,
        atom: &Expression,
        truth: bool,
        prove: &dyn Fn(&Self, Option<&Expression>) -> bool,
    ) -> bool {
        truth
            && self
                .helper_call_find(atom, true, &|child, returned| {
                    prove(child, returned).then_some(())
                })
                .is_some()
    }

    fn return_point(&self, value: Option<Expression>) -> ReturnPoint {
        ReturnPoint {
            value,
            facts: self.facts.clone(),
            guards: self.guards.clone(),
            local_scopes: self.local_scopes.clone(),
            rebound_table_paths: self.rebound_table_paths.clone(),
            definitely_rebound_paths: self.definitely_rebound_paths.clone(),
        }
    }
}

/// How many helper calls the flow follows inside one another.
const MAX_HELPER_DEPTH: usize = 8;

/// A `return` of a helper, with the state its value is read in; `None` is
/// nil.
struct ReturnPoint {
    value: Option<Expression>,
    facts: HashMap<String, ValueFact>,
    guards: Guards,
    local_scopes: Vec<HashMap<String, Option<ValueFact>>>,
    rebound_table_paths: HashSet<String>,
    definitely_rebound_paths: HashSet<String>,
}

/// Identifies a call node for the duration of one handler analysis.
fn call_key(call: &FunctionCall) -> usize {
    std::ptr::from_ref(call) as usize
}

/// Whether `call` is a method call, `receiver:name(...)`.
fn is_method_call(call: &FunctionCall) -> bool {
    matches!(
        call.suffixes().last(),
        Some(Suffix::Call(Call::MethodCall(_)))
    )
}

fn expression_key(expression: &Expression) -> usize {
    std::ptr::from_ref(expression) as usize
}
