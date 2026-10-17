use std::{collections::HashMap, path::Path};

use full_moon::{
    ast::{
        Assignment, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall,
        LocalAssignment, Prefix, Suffix, Var,
    },
    node::Node,
    visitors::{Visit, Visitor},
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
}

pub(super) fn analyze(model: &EventModel) -> Vec<Finding> {
    model.handlers().iter().flat_map(analyze_handler).collect()
}

fn analyze_handler(handler: &Handler) -> Vec<Finding> {
    let mut visitor = FlowVisitor::new(&handler.path, &handler.body, handler);
    handler.body.block().visit(&mut visitor);
    visitor.findings
}

struct FlowVisitor<'a> {
    path: &'a Path,
    facts: HashMap<String, ValueFact>,
    findings: Vec<Finding>,
}

impl<'a> FlowVisitor<'a> {
    fn new(path: &'a Path, _: &'a FunctionBody, handler: &Handler) -> Self {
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
                .unwrap_or(ValueFact::Unknown),
            Var::Expression(expression) => self
                .facts
                .get(&expression.to_string())
                .copied()
                .or_else(|| {
                    variable_root_name(expression).and_then(|name| self.facts.get(&name).copied())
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
}

impl Visitor for FlowVisitor<'_> {
    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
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

    fn visit_assignment(&mut self, assignment: &Assignment) {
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

    fn visit_function_call(&mut self, call: &FunctionCall) {
        self.inspect_sink(call);
    }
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
