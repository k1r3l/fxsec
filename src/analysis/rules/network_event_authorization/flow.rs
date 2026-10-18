use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use full_moon::{
    ast::{
        Assignment, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, If,
        LastStmt, LocalAssignment, Prefix, Stmt, Suffix, Var,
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

#[derive(Clone, Copy, Default)]
struct Guards {
    authorization: bool,
    distance: bool,
    cooldown: bool,
    client_controlled: bool,
}

impl Guards {
    fn reward_is_protected(self) -> bool {
        self.authorization || (self.distance && self.cooldown)
    }
}

struct FlowVisitor<'a> {
    path: &'a Path,
    facts: HashMap<String, ValueFact>,
    helpers: &'a HashMap<String, FunctionBody>,
    active_helpers: HashSet<String>,
    guards: Guards,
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
            helpers: &handler.helpers,
            active_helpers: HashSet::new(),
            guards: Guards::default(),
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
                .get(&expression.to_string())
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
            _ => ValueFact::Unknown,
        }
    }

    fn bind(&mut self, name: String, fact: ValueFact) {
        self.facts.insert(name, fact);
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
        let arguments = call_arguments(call);

        if target.ends_with(".AddMoney") || target.ends_with(".RemoveMoney") {
            let (recipient, value) = if arguments.len() >= 3 {
                (0, 2)
            } else {
                (usize::MAX, 1)
            };
            self.report_client_argument(
                call,
                &arguments,
                value,
                Severity::Critical,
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

        if target.ends_with(".AddItem") || target.ends_with(".RemoveItem") {
            self.report_client_argument(
                call,
                &arguments,
                1,
                Severity::Critical,
                "client-value-to-sink",
                "Client-controlled item reaches an inventory operation.",
            );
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
        if self.guards.client_controlled {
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
        if self.guards.client_controlled {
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

impl FlowVisitor<'_> {
    fn analyze_block(&mut self, block: &Block) {
        for statement in block.stmts() {
            match statement {
                Stmt::LocalAssignment(assignment) => self.bind_local_assignment(assignment),
                Stmt::Assignment(assignment) => self.bind_assignment(assignment),
                Stmt::FunctionCall(call) => self.inspect_function_call(call),
                Stmt::If(statement) => self.analyze_if(statement),
                Stmt::Do(statement) => self.analyze_block(statement.block()),
                Stmt::GenericFor(statement) => self.analyze_block(statement.block()),
                Stmt::NumericFor(statement) => self.analyze_block(statement.block()),
                Stmt::Repeat(statement) => self.analyze_block(statement.block()),
                Stmt::While(statement) => self.analyze_block(statement.block()),
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    fn bind_local_assignment(&mut self, assignment: &LocalAssignment) {
        let values = assignment
            .expressions()
            .iter()
            .map(|expression| self.fact(expression))
            .collect::<Vec<_>>();
        for (index, name) in assignment.names().iter().enumerate() {
            self.bind(
                name.token().to_string(),
                values.get(index).copied().unwrap_or(ValueFact::Unknown),
            );
        }
    }

    fn bind_assignment(&mut self, assignment: &Assignment) {
        let values = assignment
            .expressions()
            .iter()
            .map(|expression| self.fact(expression))
            .collect::<Vec<_>>();
        for (index, variable) in assignment.variables().iter().enumerate() {
            let fact = values.get(index).copied().unwrap_or(ValueFact::Unknown);
            match variable {
                Var::Name(name) => self.bind(name.token().to_string(), fact),
                Var::Expression(expression) => self.bind(expression.to_string(), fact),
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    fn analyze_if(&mut self, statement: &If) {
        let condition_is_client_controlled =
            self.fact(statement.condition()).is_client_controlled();
        let is_authorization =
            !condition_is_client_controlled && condition_is_authorization(statement.condition());
        let is_distance =
            !condition_is_client_controlled && condition_is_distance(statement.condition());
        let is_cooldown =
            !condition_is_client_controlled && condition_is_cooldown(statement.condition());

        if block_returns(statement.block()) {
            self.mark_bounded_client_values(statement.condition());
            self.guards.authorization |= is_authorization;
            self.guards.distance |= is_distance;
            self.guards.cooldown |= is_cooldown;
            return;
        }

        let outer_guards = self.guards;
        self.guards.authorization |= is_authorization;
        self.guards.distance |= is_distance;
        self.guards.cooldown |= is_cooldown;
        self.guards.client_controlled |= condition_is_client_controlled;
        self.analyze_block(statement.block());
        self.guards = outer_guards;

        if let Some(else_block) = statement.else_block() {
            self.analyze_block(else_block);
        }
        if let Some(else_if) = statement.else_if() {
            for branch in else_if {
                let outer_guards = self.guards;
                let condition_is_client_controlled =
                    self.fact(branch.condition()).is_client_controlled();
                self.guards.client_controlled |= condition_is_client_controlled;
                self.guards.authorization |= !condition_is_client_controlled
                    && condition_is_authorization(branch.condition());
                self.analyze_block(branch.block());
                self.guards = outer_guards;
            }
        }
    }

    fn mark_bounded_client_values(&mut self, condition: &Expression) {
        let condition = condition.to_string();
        if !(condition.contains("type(") || condition.contains('<') || condition.contains('>')) {
            return;
        }
        let bounded = self
            .facts
            .iter()
            .filter(|(name, fact)| {
                **fact == ValueFact::ClientControlled && condition.contains(*name)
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
            helpers: self.helpers,
            active_helpers: self.active_helpers.clone(),
            guards: self.guards,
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

fn condition_is_authorization(condition: &Expression) -> bool {
    let condition = condition.to_string();
    condition.contains("IsPlayerAceAllowed") || condition.contains("PlayerData.job")
}

fn condition_is_distance(condition: &Expression) -> bool {
    let condition = condition.to_string();
    condition.contains("GetEntityCoords") || condition.contains("GetPlayerPed")
}

fn condition_is_cooldown(condition: &Expression) -> bool {
    condition.to_string().contains("GetGameTimer")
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
