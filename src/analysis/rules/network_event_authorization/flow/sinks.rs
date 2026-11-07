use full_moon::{
    ast::{BinOp, Expression, FunctionCall, UnOp, Var},
    node::Node,
};

use crate::analysis::{Finding, Location, Severity};
use crate::policy::SinkKind;

use super::super::RULE_ID;
use super::{
    FlowVisitor, ValueFact,
    syntax::{call_arguments, call_target, static_number},
};

impl FlowVisitor<'_> {
    pub(super) fn report(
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

    pub(super) fn report_client_argument(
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

    pub(super) fn report_bounded_client_argument(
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

    pub(super) fn inspect_sink(&mut self, call: &FunctionCall) {
        let Some(target) = call_target(call) else {
            return;
        };
        if self.is_shadowed_root(&target) || self.is_definitely_rebound_target(&target) {
            return;
        }
        let arguments = call_arguments(call);
        let sink_kind = self
            .policy
            .sink(&target)
            .map(|sink| sink.kind)
            .or_else(|| player_method_kind(&target));

        if matches!(sink_kind, Some(SinkKind::MoneyAdd | SinkKind::MoneyRemove)) {
            let value_severity = if sink_kind == Some(SinkKind::MoneyRemove) {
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
            if sink_kind == Some(SinkKind::MoneyAdd)
                && !arguments.get(value).is_some_and(|argument| {
                    self.fact(argument).is_client_controlled()
                        || self.fact(argument).is_bounded_client_value()
                })
                && (recipient == usize::MAX
                    || !arguments
                        .get(recipient)
                        .is_some_and(|argument| self.fact(argument).is_client_controlled()))
            {
                self.report_reward_or_bad_guard(
                    call,
                    arguments.get(value).copied(),
                    arguments.get(recipient).copied(),
                );
            }
            return;
        }

        if matches!(
            sink_kind,
            Some(SinkKind::InventoryAdd | SinkKind::InventoryRemove)
        ) {
            let paid_catalog_item = sink_kind == Some(SinkKind::InventoryAdd)
                && arguments.get(1).is_some_and(|item| {
                    matches!(item, Expression::Var(Var::Name(name))
                        if self.guards.paid_item.as_deref() == Some(name.token().to_string().as_str()))
                        && arguments.first().is_some_and(|recipient| self.fact(recipient) == ValueFact::TrustedSource)
                        && arguments.get(2).is_some_and(|amount| is_single_item(amount))
                });
            if sink_kind == Some(SinkKind::InventoryAdd) && !paid_catalog_item {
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
            if sink_kind == Some(SinkKind::InventoryAdd)
                && !arguments
                    .iter()
                    .take(3)
                    .any(|argument| self.fact(argument).is_client_controlled())
            {
                self.report_protected_inventory_operation(call, &arguments);
            }
            if sink_kind == Some(SinkKind::InventoryAdd) {
                if paid_catalog_item {
                    self.guards.paid_item = None;
                } else if self.paid_fixed_grant(&arguments) {
                    self.guards.paid_fixed_item = false;
                }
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

    pub(super) fn report_reward_or_bad_guard(
        &mut self,
        call: &FunctionCall,
        amount: Option<&Expression>,
        recipient: Option<&Expression>,
    ) {
        let sold_price_matches = amount.is_some_and(|amount| {
            matches!(amount, Expression::Var(Var::Name(name))
                if self.guards.sold_price.as_deref() == Some(name.token().to_string().as_str()))
        });
        let verified_sale = sold_price_matches
            && recipient.is_some_and(|recipient| self.fact(recipient) == ValueFact::TrustedSource);
        if sold_price_matches {
            self.guards.sold_price = None;
        }
        if verified_sale {
            return;
        }
        if self.guards.client_controlled && !self.guards.reward_is_protected() {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected reward.",
            );
        } else if amount.is_some_and(|amount| self.is_server_reward_amount(amount))
            && !self.guards.reward_is_protected()
        {
            self.report(
                call,
                Severity::Medium,
                "unguarded-reward",
                "A server-configured reward is reachable without a verified entitlement or applicable server-side guards.",
            );
        }
    }

    pub(super) fn is_server_reward_amount(&self, expression: &Expression) -> bool {
        match expression {
            Expression::Number(_) => true,
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator {
                unop: UnOp::Minus(_),
                expression,
            } => self.is_server_reward_amount(expression),
            Expression::BinaryOperator {
                lhs,
                binop: BinOp::Plus(_) | BinOp::Minus(_) | BinOp::Star(_) | BinOp::Slash(_),
                rhs,
            } => self.is_server_reward_amount(lhs) && self.is_server_reward_amount(rhs),
            _ => self.fact(expression) == ValueFact::ServerConfigured,
        }
    }

    pub(super) fn report_protected_inventory_operation(
        &mut self,
        call: &FunctionCall,
        arguments: &[&Expression],
    ) {
        let item = arguments.get(1).copied();
        let is_weapon = item.is_some_and(|item| item.to_string().contains("weapon_"));
        if self.guards.client_controlled
            && !self.guards.authorization
            && !self.paid_fixed_grant(arguments)
        {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected inventory operation.",
            );
        } else if is_weapon && !self.guards.authorization && !self.paid_fixed_grant(arguments) {
            self.report(
                call,
                Severity::Medium,
                "missing-authorization",
                "A protected inventory operation lacks a server-side authorization guard.",
            );
        }
    }

    pub(super) fn paid_fixed_grant(&self, arguments: &[&Expression]) -> bool {
        self.guards.paid_fixed_item
            && arguments
                .get(1)
                .is_some_and(|item| matches!(item, Expression::String(_)))
            && arguments
                .first()
                .is_some_and(|recipient| self.fact(recipient) == ValueFact::TrustedSource)
            && arguments
                .get(2)
                .is_some_and(|amount| is_single_item(amount))
    }
}

pub(super) fn is_single_item(expression: &Expression) -> bool {
    static_number(expression) == Some(1.0)
}

fn player_method_kind(target: &str) -> Option<SinkKind> {
    if target.ends_with(".Functions.AddMoney") {
        Some(SinkKind::MoneyAdd)
    } else if target.ends_with(".Functions.RemoveMoney") {
        Some(SinkKind::MoneyRemove)
    } else if target.ends_with(".Functions.AddItem") {
        Some(SinkKind::InventoryAdd)
    } else if target.ends_with(".Functions.RemoveItem") {
        Some(SinkKind::InventoryRemove)
    } else {
        None
    }
}
