use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use full_moon::{
    ast::{
        Assignment, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, If,
        LastStmt, LocalAssignment, NumericFor, Prefix, Stmt, Suffix, UnOp, Var,
    },
    node::Node,
};

use crate::analysis::{Finding, Location, Severity};

use super::{
    RULE_ID,
    model::{EventModel, Handler, ParameterTrust},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ValueFact {
    ClientControlled,
    TrustedSource,
    ServerDerived,
    ServerPlayer,
    ServerCoordinates,
    Bounded,
    Unknown,
}

impl ValueFact {
    fn join(self, other: Self) -> Self {
        use ValueFact::*;
        match (self, other) {
            (ClientControlled, _) | (_, ClientControlled) => ClientControlled,
            (Unknown, _) | (_, Unknown) => Unknown,
            (Bounded, _) | (_, Bounded) => Bounded,
            (ServerPlayer, ServerPlayer) => ServerPlayer,
            (ServerCoordinates, ServerCoordinates) => ServerCoordinates,
            (ServerPlayer | ServerCoordinates, _) | (_, ServerPlayer | ServerCoordinates) => {
                ServerDerived
            }
            (ServerDerived, _) | (_, ServerDerived) => ServerDerived,
            _ => TrustedSource,
        }
    }

    fn is_client_controlled(self) -> bool {
        self == Self::ClientControlled
    }

    fn is_bounded_client_value(self) -> bool {
        self == Self::Bounded
    }
}

pub(super) fn analyze(model: &EventModel) -> Vec<Finding> {
    model.handlers().iter().flat_map(analyze_handler).collect()
}

fn analyze_handler(handler: &Handler) -> Vec<Finding> {
    let mut visitor = FlowVisitor::new(&handler.path, handler);
    visitor.analyze_block(handler.body.block());
    visitor.findings
}

#[derive(Clone, Default)]
struct Guards {
    authorization: bool,
    distance: bool,
    cooldown_table: Option<String>,
    cooldown_written_table: Option<String>,
    client_controlled: bool,
}

impl Guards {
    fn reward_is_protected(&self) -> bool {
        self.authorization
            || (self.distance
                && self.cooldown_table.is_some()
                && self.cooldown_table == self.cooldown_written_table)
    }

    fn join(&self, other: &Self) -> Self {
        Self {
            authorization: self.authorization && other.authorization,
            distance: self.distance && other.distance,
            cooldown_table: (self.cooldown_table == other.cooldown_table)
                .then(|| self.cooldown_table.clone())
                .flatten(),
            cooldown_written_table: (self.cooldown_written_table == other.cooldown_written_table)
                .then(|| self.cooldown_written_table.clone())
                .flatten(),
            client_controlled: self.client_controlled && other.client_controlled,
        }
    }
}

fn join_branch_facts(
    outcomes: &[(HashMap<String, ValueFact>, Guards)],
) -> HashMap<String, ValueFact> {
    let names = outcomes
        .iter()
        .flat_map(|(facts, _)| facts.keys().cloned())
        .collect::<HashSet<_>>();
    names
        .into_iter()
        .map(|name| {
            let fact = outcomes
                .iter()
                .map(|(facts, _)| facts.get(&name).copied().unwrap_or(ValueFact::Unknown))
                .reduce(ValueFact::join)
                .unwrap_or(ValueFact::Unknown);
            (name, fact)
        })
        .collect()
}

struct FlowVisitor<'a> {
    path: &'a Path,
    facts: HashMap<String, ValueFact>,
    parameter_names: HashSet<String>,
    local_scopes: Vec<HashMap<String, Option<ValueFact>>>,
    helpers: &'a HashMap<String, FunctionBody>,
    active_helpers: HashSet<String>,
    guards: Guards,
    terminated: bool,
    findings: Vec<Finding>,
}

impl<'a> FlowVisitor<'a> {
    fn new(path: &'a Path, handler: &'a Handler) -> Self {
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
            facts,
            parameter_names: handler
                .parameters
                .iter()
                .map(|parameter| parameter.name.clone())
                .collect(),
            local_scopes: Vec::new(),
            helpers: &handler.helpers,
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
            Var::Name(name) => self
                .facts
                .get(&name.token().to_string())
                .copied()
                .or_else(|| {
                    (name.token().to_string() == "Config").then_some(ValueFact::ServerDerived)
                })
                .unwrap_or(ValueFact::Unknown),
            Var::Expression(expression) => self
                .facts
                .get(&static_field_path(expression).unwrap_or_else(|| expression.to_string()))
                .copied()
                .or_else(|| {
                    variable_root_name(expression).and_then(|name| self.facts.get(&name).copied())
                })
                .or_else(|| {
                    (variable_root_name(expression).as_deref() == Some("Config"))
                        .then_some(ValueFact::ServerDerived)
                })
                .unwrap_or(ValueFact::Unknown),
            #[allow(unreachable_patterns)]
            _ => ValueFact::Unknown,
        }
    }

    fn call_result_fact(&self, call: &FunctionCall) -> ValueFact {
        let target = call_target(call);
        if target
            .as_deref()
            .is_some_and(|target| self.is_shadowed_root(target))
        {
            return ValueFact::Unknown;
        }
        let arguments = call_arguments(call);
        match target.as_deref() {
            Some("tonumber") | Some("tostring") => arguments
                .first()
                .map(|argument| self.fact(argument))
                .unwrap_or(ValueFact::Unknown),
            Some("string.format") => arguments
                .iter()
                .map(|argument| self.fact(argument))
                .fold(ValueFact::ServerDerived, ValueFact::join),
            Some("GetPlayerPed") | Some("exports.qbx_core.GetPlayer") => arguments
                .first()
                .map(|argument| match self.fact(argument) {
                    ValueFact::TrustedSource | ValueFact::ServerDerived => {
                        if target.as_deref() == Some("exports.qbx_core.GetPlayer") {
                            ValueFact::ServerPlayer
                        } else {
                            ValueFact::ServerDerived
                        }
                    }
                    ValueFact::ClientControlled | ValueFact::Bounded => ValueFact::ClientControlled,
                    _ => ValueFact::Unknown,
                })
                .unwrap_or(ValueFact::Unknown),
            Some("GetEntityCoords") => arguments
                .first()
                .map(|argument| match self.fact(argument) {
                    ValueFact::ServerDerived | ValueFact::ServerCoordinates => {
                        ValueFact::ServerCoordinates
                    }
                    ValueFact::ClientControlled | ValueFact::Bounded => ValueFact::ClientControlled,
                    _ => ValueFact::Unknown,
                })
                .unwrap_or(ValueFact::Unknown),
            _ => ValueFact::Unknown,
        }
    }

    fn bind(&mut self, name: String, fact: ValueFact) {
        if !name.contains(['.', '[']) {
            let prefix = format!("{name}.");
            self.facts.retain(|key, _| !key.starts_with(&prefix));
        }
        self.facts.insert(name, fact);
    }

    fn bind_local(&mut self, name: String, fact: ValueFact) {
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

    fn is_shadowed_root(&self, target: &str) -> bool {
        let root = target.split('.').next().unwrap_or(target);
        self.parameter_names.contains(root)
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
    }

    fn report(
        &mut self,
        call: &FunctionCall,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        let position = call.start_position().unwrap_or_default();
        self.findings.push(Finding {
            rule_id: RULE_ID,
            severity,
            message: format!("[{category}] {detail}"),
            location: Location {
                path: self.path.to_path_buf(),
                line: position.line(),
                column: position.character(),
                end_line: None,
                end_column: None,
            },
        });
    }

    fn report_client_argument(
        &mut self,
        call: &FunctionCall,
        arguments: &[&Expression],
        index: usize,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        if arguments
            .get(index)
            .is_some_and(|argument| self.fact(argument).is_client_controlled())
        {
            self.report(call, severity, category, detail);
        }
    }

    fn report_bounded_client_argument(
        &mut self,
        call: &FunctionCall,
        arguments: &[&Expression],
        index: usize,
        detail: &str,
    ) {
        if arguments
            .get(index)
            .is_some_and(|argument| self.fact(argument).is_bounded_client_value())
        {
            self.report(call, Severity::Medium, "client-value-to-sink", detail);
        }
    }

    fn inspect_sink(&mut self, call: &FunctionCall) {
        let Some(target) = call_target(call) else {
            return;
        };
        if self.is_shadowed_root(&target) {
            return;
        }
        let arguments = call_arguments(call);

        if is_money_sink(&target) {
            let value_severity = if target.ends_with(".RemoveMoney") {
                Severity::High
            } else {
                Severity::Critical
            };
            let (recipient, value) = if arguments.len() >= 3 {
                (0, 2)
            } else {
                (usize::MAX, 1)
            };
            self.report_client_argument(
                call,
                &arguments,
                value,
                value_severity,
                "client-value-to-sink",
                "Client-controlled value reaches a money operation.",
            );
            self.report_bounded_client_argument(
                call,
                &arguments,
                value,
                "A range-limited client value reaches a money operation.",
            );
            if recipient != usize::MAX {
                self.report_client_argument(
                    call,
                    &arguments,
                    recipient,
                    Severity::High,
                    "client-identity",
                    "Client-controlled identity reaches a money operation.",
                );
            }
            if target.ends_with(".AddMoney")
                && !arguments
                    .get(value)
                    .is_some_and(|argument| self.fact(argument).is_client_controlled())
                && (recipient == usize::MAX
                    || !arguments
                        .get(recipient)
                        .is_some_and(|argument| self.fact(argument).is_client_controlled()))
            {
                self.report_reward_or_bad_guard(call, arguments.get(value).copied());
            }
            return;
        }

        if is_inventory_sink(&target) {
            if target.ends_with(".AddItem") {
                self.report_client_argument(
                    call,
                    &arguments,
                    1,
                    Severity::Critical,
                    "client-value-to-sink",
                    "Client-controlled item reaches an inventory operation.",
                );
            }
            self.report_client_argument(
                call,
                &arguments,
                2,
                Severity::Critical,
                "client-value-to-sink",
                "Client-controlled amount reaches an inventory operation.",
            );
            self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::High,
                "client-identity",
                "Client-controlled identity reaches an inventory operation.",
            );
            if target.ends_with(".AddItem")
                && !arguments
                    .iter()
                    .take(3)
                    .any(|argument| self.fact(argument).is_client_controlled())
            {
                self.report_protected_inventory_operation(call, arguments.get(1).copied());
            }
            return;
        }

        if target == "DropPlayer" && !self.guards.authorization {
            let severity = if self.guards.client_controlled
                || arguments
                    .first()
                    .is_some_and(|argument| self.fact(argument).is_client_controlled())
            {
                Severity::High
            } else {
                Severity::Medium
            };
            let category = if self.guards.client_controlled {
                "guard-on-client-data"
            } else {
                "missing-authorization"
            };
            self.report(
                call,
                severity,
                category,
                "Sensitive player moderation operation lacks a server-side authorization guard.",
            );
            return;
        }

        if target.starts_with("MySQL.") {
            self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::Critical,
                "sqli",
                "Client-controlled value is interpolated into an SQL query.",
            );
            return;
        }

        match target.as_str() {
            "ExecuteCommand" => self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::Critical,
                "client-controlled-command",
                "Client-controlled command reaches server command execution.",
            ),
            "PerformHttpRequest" => self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::High,
                "client-controlled-url",
                "Client-controlled URL reaches a server HTTP request.",
            ),
            "SaveResourceFile" => {
                self.report_client_argument(
                    call,
                    &arguments,
                    1,
                    Severity::Critical,
                    "client-controlled-file-path",
                    "Client-controlled file path reaches a server file write.",
                );
                self.report_client_argument(
                    call,
                    &arguments,
                    2,
                    Severity::Critical,
                    "client-controlled-file-path",
                    "Client-controlled content reaches a server file write.",
                );
            }
            _ => {}
        }
    }

    fn report_reward_or_bad_guard(&mut self, call: &FunctionCall, amount: Option<&Expression>) {
        if self.guards.client_controlled && !self.guards.reward_is_protected() {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected reward.",
            );
        } else if amount.is_some_and(is_numeric_literal) && !self.guards.reward_is_protected() {
            self.report(
                call,
                Severity::Medium,
                "unguarded-reward",
                "A fixed server reward is reachable without an authorization, distance, and cooldown guard.",
            );
        }
    }

    fn report_protected_inventory_operation(
        &mut self,
        call: &FunctionCall,
        item: Option<&Expression>,
    ) {
        let is_weapon = item.is_some_and(|item| item.to_string().contains("weapon_"));
        if self.guards.client_controlled && !self.guards.authorization {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected inventory operation.",
            );
        } else if is_weapon && !self.guards.authorization {
            self.report(
                call,
                Severity::Medium,
                "missing-authorization",
                "A protected inventory operation lacks a server-side authorization guard.",
            );
        }
    }
}

fn is_numeric_literal(expression: &Expression) -> bool {
    matches!(expression, Expression::Number(_))
}

fn is_money_sink(target: &str) -> bool {
    ["AddMoney", "RemoveMoney"].iter().any(|operation| {
        target == format!("exports.qbx_core.{operation}")
            || target.ends_with(&format!(".Functions.{operation}"))
    })
}

fn is_inventory_sink(target: &str) -> bool {
    ["AddItem", "RemoveItem"].iter().any(|operation| {
        target == format!("exports.ox_inventory.{operation}")
            || target.ends_with(&format!(".Functions.{operation}"))
    })
}

impl FlowVisitor<'_> {
    fn analyze_block(&mut self, block: &Block) {
        self.local_scopes.push(HashMap::new());
        for statement in block.stmts() {
            if self.terminated {
                break;
            }
            match statement {
                Stmt::LocalAssignment(assignment) => self.bind_local_assignment(assignment),
                Stmt::Assignment(assignment) => self.bind_assignment(assignment),
                Stmt::FunctionCall(call) => self.inspect_call_tree(call),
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
        for (name, previous) in self.local_scopes.pop().expect("block scope") {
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
            if let Some(fields) = fields.get(index) {
                self.bind_table_fields(&name, fields);
            }
        }
    }

    fn analyze_optional_loop(&mut self, block: &Block) {
        let entry_facts = self.facts.clone();
        let entry_guards = self.guards.clone();
        self.analyze_block(block);
        if !self.terminated {
            self.facts = join_branch_facts(&[
                (entry_facts, entry_guards.clone()),
                (self.facts.clone(), self.guards.clone()),
            ]);
            self.guards = entry_guards.join(&self.guards);
        } else {
            self.facts = entry_facts;
            self.guards = entry_guards;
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
            if let (Var::Expression(variable), Some(value)) =
                (variable, assignment.expressions().iter().nth(index))
                && let Some(table) = self.is_source_indexed_timer_write(variable, value)
            {
                self.guards.cooldown_written_table = Some(table);
            }
            match variable {
                Var::Name(name) => {
                    let name = name.token().to_string();
                    self.bind(name.clone(), fact);
                    if let Some(fields) = fields.get(index) {
                        self.bind_table_fields(&name, fields);
                    }
                }
                Var::Expression(expression) => {
                    if let Some(path) = static_field_path(expression) {
                        self.facts.insert(path, fact);
                    } else if let Some(root) = variable_root_name(expression) {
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

    fn is_source_indexed_timer_write(
        &self,
        variable: &full_moon::ast::VarExpression,
        value: &Expression,
    ) -> Option<String> {
        (self.contains_native_call(value, "GetGameTimer")
            && variable.suffixes().any(|suffix| {
                matches!(suffix, Suffix::Index(full_moon::ast::Index::Brackets { expression, .. })
                    if self.fact(expression) == ValueFact::TrustedSource)
            }))
        .then(|| variable_root_name(variable))
        .flatten()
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
        let mut outcomes = Vec::new();
        let mut may_reach_next = true;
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
            self.guards = entry_guards.clone();
            self.terminated = false;
            self.inspect_expression_calls(condition);
            let truth = static_truth(condition);
            if truth == Some(false) {
                continue;
            }
            let client_controlled = self.condition_uses_client_data(condition);
            self.guards.client_controlled |= client_controlled;
            self.guards.authorization |=
                !client_controlled && self.condition_is_authorization(condition, false);
            self.guards.distance |=
                !client_controlled && self.condition_is_distance(condition, false);
            if !client_controlled
                && let Some(table) = self.condition_cooldown_table(condition, false)
            {
                self.guards.cooldown_table = Some(table);
            }
            self.analyze_block(block);
            if !self.terminated && !block_returns(block) {
                outcomes.push((self.facts.clone(), self.guards.clone()));
            }
            if truth == Some(true) {
                may_reach_next = false;
            }
        }

        self.facts = entry_facts;
        self.guards = entry_guards.clone();
        self.terminated = false;
        if may_reach_next && let Some(else_block) = statement.else_block() {
            if statement.else_if().is_none() {
                let client_controlled = self.condition_uses_client_data(statement.condition());
                self.guards.client_controlled |= client_controlled;
                self.guards.authorization |= !client_controlled
                    && self.condition_is_authorization(statement.condition(), true);
            }
            self.analyze_block(else_block);
            if !self.terminated && !block_returns(else_block) {
                outcomes.push((self.facts.clone(), self.guards.clone()));
            }
        } else if may_reach_next {
            if block_returns(statement.block())
                && statement.else_if().is_none()
                && static_truth(statement.condition()) != Some(false)
            {
                self.mark_bounded_client_values(statement.condition());
                let client_controlled = self.condition_uses_client_data(statement.condition());
                self.guards.authorization |= !client_controlled
                    && self.condition_is_authorization(statement.condition(), true);
                self.guards.distance |=
                    !client_controlled && self.condition_is_distance(statement.condition(), true);
                if !client_controlled
                    && let Some(table) = self.condition_cooldown_table(statement.condition(), true)
                {
                    self.guards.cooldown_table = Some(table);
                }
            }
            outcomes.push((self.facts.clone(), self.guards.clone()));
        }
        if outcomes.is_empty() {
            self.terminated = true;
            return;
        }
        self.facts = join_branch_facts(&outcomes);
        self.terminated = false;
        self.guards = outcomes
            .iter()
            .map(|(_, guards)| guards.clone())
            .reduce(|left, right| left.join(&right))
            .unwrap_or(entry_guards);
    }

    fn condition_uses_client_data(&self, expression: &Expression) -> bool {
        if matches!(
            self.fact(expression),
            ValueFact::ClientControlled | ValueFact::Bounded
        ) {
            return true;
        }
        match expression {
            Expression::FunctionCall(call) => call_arguments(call)
                .iter()
                .any(|argument| self.condition_uses_client_data(argument)),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.condition_uses_client_data(lhs) || self.condition_uses_client_data(rhs)
            }
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => {
                self.condition_uses_client_data(expression)
            }
            Expression::Var(Var::Expression(variable)) => variable.suffixes().any(|suffix| {
                matches!(suffix, Suffix::Index(full_moon::ast::Index::Brackets { expression, .. })
                    if self.condition_uses_client_data(expression))
            }),
            _ => false,
        }
    }

    fn condition_is_authorization(&self, condition: &Expression, after_return: bool) -> bool {
        let text = condition.to_string();
        if self.contains_trusted_ace_call(condition) {
            return text.contains("not IsPlayerAceAllowed") == after_return;
        }
        if self.facts.iter().any(|(name, fact)| {
            *fact == ValueFact::ServerPlayer && text.contains(&format!("{name}.PlayerData.job"))
        }) {
            return text.contains("~=") == after_return;
        }
        false
    }

    fn contains_trusted_ace_call(&self, expression: &Expression) -> bool {
        match expression {
            Expression::FunctionCall(call) => {
                (call_target(call).as_deref() == Some("IsPlayerAceAllowed")
                    && !self.is_shadowed_root("IsPlayerAceAllowed")
                    && call_arguments(call)
                        .first()
                        .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource))
                    || call_arguments(call)
                        .iter()
                        .any(|argument| self.contains_trusted_ace_call(argument))
            }
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.contains_trusted_ace_call(lhs) || self.contains_trusted_ace_call(rhs)
            }
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => {
                self.contains_trusted_ace_call(expression)
            }
            _ => false,
        }
    }

    fn condition_is_distance(&self, condition: &Expression, after_return: bool) -> bool {
        let text = condition.to_string();
        let has_coordinates = self.contains_server_coordinate_call(condition)
            || self.facts.iter().any(|(name, fact)| {
                *fact == ValueFact::ServerCoordinates && contains_identifier(&text, name)
            });
        has_coordinates
            && if after_return {
                text.contains('>')
            } else {
                text.contains('<')
            }
    }

    fn condition_cooldown_table(
        &self,
        condition: &Expression,
        after_return: bool,
    ) -> Option<String> {
        let text = condition.to_string();
        if !self.contains_native_call(condition, "GetGameTimer")
            || !(if after_return {
                text.contains('>')
            } else {
                text.contains('<')
            })
        {
            return None;
        }
        self.source_indexed_table(condition)
    }

    fn contains_native_call(&self, expression: &Expression, target: &str) -> bool {
        match expression {
            Expression::FunctionCall(call) => {
                (call_target(call).as_deref() == Some(target) && !self.is_shadowed_root(target))
                    || call_arguments(call)
                        .iter()
                        .any(|argument| self.contains_native_call(argument, target))
            }
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.contains_native_call(lhs, target) || self.contains_native_call(rhs, target)
            }
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => {
                self.contains_native_call(expression, target)
            }
            _ => false,
        }
    }

    fn source_indexed_table(&self, expression: &Expression) -> Option<String> {
        match expression {
            Expression::Var(Var::Expression(variable)) => {
                variable.suffixes().find_map(|suffix| match suffix {
                    Suffix::Index(full_moon::ast::Index::Brackets { expression, .. })
                        if self.fact(expression) == ValueFact::TrustedSource =>
                    {
                        variable_root_name(variable)
                    }
                    _ => None,
                })
            }
            Expression::BinaryOperator { lhs, rhs, .. } => self
                .source_indexed_table(lhs)
                .or_else(|| self.source_indexed_table(rhs)),
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.source_indexed_table(expression),
            _ => None,
        }
    }

    fn contains_server_coordinate_call(&self, expression: &Expression) -> bool {
        match expression {
            Expression::FunctionCall(call) => {
                (call_target(call).as_deref() == Some("GetEntityCoords")
                    && self.call_result_fact(call) == ValueFact::ServerCoordinates)
                    || call_arguments(call)
                        .iter()
                        .any(|argument| self.contains_server_coordinate_call(argument))
            }
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.contains_server_coordinate_call(lhs)
                    || self.contains_server_coordinate_call(rhs)
            }
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => {
                self.contains_server_coordinate_call(expression)
            }
            _ => false,
        }
    }

    fn mark_bounded_client_values(&mut self, condition: &Expression) {
        let condition = condition.to_string().replace(char::is_whitespace, "");
        if !condition.contains("or") {
            return;
        }
        let bounded = self
            .facts
            .iter()
            .filter(|(name, fact)| {
                **fact == ValueFact::ClientControlled
                    && condition.contains(&format!("type({name})"))
                    && condition.contains(&format!("{name}<"))
                    && condition.contains(&format!("{name}>"))
            })
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        for name in bounded {
            self.bind(name, ValueFact::Bounded);
        }
    }

    fn inspect_function_call(&mut self, call: &FunctionCall) {
        let Some(target) = call_target(call) else {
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

        let argument_facts = call_arguments(call)
            .iter()
            .map(|argument| self.fact(argument))
            .collect::<Vec<_>>();
        let mut child = Self {
            path: self.path,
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
            helpers: self.helpers,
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
        self.findings.extend(child.findings);
        self.active_helpers.remove(&target);
    }
}

fn block_returns(block: &Block) -> bool {
    matches!(block.last_stmt(), Some(LastStmt::Return(_)))
}

fn static_truth(expression: &Expression) -> Option<bool> {
    match expression {
        Expression::Symbol(token) => match token.token().to_string().as_str() {
            "true" => Some(true),
            "false" | "nil" => Some(false),
            _ => None,
        },
        Expression::Parentheses { expression, .. } => static_truth(expression),
        _ => None,
    }
}

fn static_number(expression: &Expression) -> Option<f64> {
    match expression {
        Expression::Number(token) => token.token().to_string().parse().ok(),
        Expression::Parentheses { expression, .. } => static_number(expression),
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => static_number(expression).map(|value| -value),
        _ => None,
    }
}

fn numeric_for_runs(statement: &NumericFor) -> Option<bool> {
    let (Some(start), Some(end)) = (
        static_number(statement.start()),
        static_number(statement.end()),
    ) else {
        return None;
    };
    let step = match statement.step() {
        Some(expression) => static_number(expression)?,
        None => 1.0,
    };
    if !start.is_finite() || !end.is_finite() || !step.is_finite() || step == 0.0 {
        return None;
    }
    Some((end - start) / step >= 0.0)
}

fn contains_identifier(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(index, _)| {
        let before = text[..index].chars().next_back();
        let after = text[index + name.len()..].chars().next();
        !before.is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
            && !after.is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
    })
}

fn call_target(call: &FunctionCall) -> Option<String> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut target = name.token().to_string();
    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                target.push('.');
                target.push_str(&name.token().to_string());
            }
            Suffix::Call(Call::AnonymousCall(_)) => return Some(target),
            Suffix::Call(Call::MethodCall(method)) => {
                target.push('.');
                target.push_str(&method.name().token().to_string());
                return Some(target);
            }
            Suffix::Index(_) => return None,
            #[allow(unreachable_patterns)]
            _ => return None,
        }
    }
    None
}

fn call_arguments(call: &FunctionCall) -> Vec<&Expression> {
    call.suffixes()
        .find_map(|suffix| match suffix {
            Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. })) => {
                Some(arguments.iter().collect())
            }
            Suffix::Call(Call::MethodCall(method)) => match method.args() {
                FunctionArgs::Parentheses { arguments, .. } => Some(arguments.iter().collect()),
                _ => Some(Vec::new()),
            },
            _ => None,
        })
        .unwrap_or_default()
}

fn variable_root_name(variable: &full_moon::ast::VarExpression) -> Option<String> {
    match variable.prefix() {
        Prefix::Name(name) => Some(name.token().to_string()),
        Prefix::Expression(_) => None,
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

fn static_field_path(variable: &full_moon::ast::VarExpression) -> Option<String> {
    let mut path = variable_root_name(variable)?;
    for suffix in variable.suffixes() {
        let Suffix::Index(full_moon::ast::Index::Dot { name, .. }) = suffix else {
            return None;
        };
        path.push('.');
        path.push_str(&name.token().to_string());
    }
    Some(path)
}
