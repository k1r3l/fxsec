//! Cooldowns: tables indexed by the triggering client that are checked against
//! the game timer and then armed with a later time.

use full_moon::ast::{BinOp, Expression, FunctionCall, Suffix, Var};

use super::{
    FlowVisitor, ValueFact,
    syntax::{
        boolean_literal, call_or_method_arguments, comparison_proves_not_greater, condition_proves,
        policy_call_target, static_number, variable_root_name, without_parentheses,
    },
};

impl FlowVisitor<'_> {
    pub(super) fn condition_cooldown_table(
        &self,
        condition: &Expression,
        after_return: bool,
    ) -> Option<String> {
        if let Some(table) = self.source_indexed_table(condition)
            && condition_proves(condition, !after_return, &|atom, truth| {
                let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
                    return false;
                };
                let left = self.source_indexed_table(lhs).as_deref() == Some(table.as_str());
                let right = self.source_indexed_table(rhs).as_deref() == Some(table.as_str());
                let left_timer = self.is_timer_value(lhs);
                let right_timer = self.is_timer_value(rhs);
                ((left && right_timer && !right && !left_timer)
                    || (right && left_timer && !left && !right_timer))
                    && comparison_proves_not_greater(binop, truth, left)
            })
        {
            return Some(table);
        }

        self.cooldowns
            .iter()
            .filter(|spec| spec.resource == self.resource_name)
            .find(|spec| {
                condition_proves(condition, !after_return, &|atom, truth| {
                    let (call, active) = match atom {
                        Expression::FunctionCall(call) => (call, truth),
                        Expression::BinaryOperator { lhs, binop, rhs } => {
                            let (call, expected) = match
                                (without_parentheses(lhs), without_parentheses(rhs))
                            {
                                (Expression::FunctionCall(call), literal) => {
                                    (call, boolean_literal(literal))
                                }
                                (literal, Expression::FunctionCall(call)) => {
                                    (call, boolean_literal(literal))
                                }
                                _ => return false,
                            };
                            let Some(expected) = expected else { return false };
                            let active = match binop {
                                BinOp::TwoEqual(_) => truth == expected,
                                BinOp::TildeEqual(_) => truth != expected,
                                _ => return false,
                            };
                            (call, active)
                        }
                        _ => return false,
                    };
                    !active
                        && policy_call_target(call).as_deref() == Some(spec.check.as_str())
                        && !self.is_shadowed_root(&spec.check)
                        && !self.is_rebound_target(&spec.check)
                        && matches!(call_or_method_arguments(call).as_slice(), [source] if self.fact(source) == ValueFact::TrustedSource)
                })
            })
            .map(|spec| format!("policy:{}", spec.check))
    }

    pub(super) fn observe_cooldown_arm(&mut self, call: &FunctionCall) {
        let Some(target) = policy_call_target(call) else {
            return;
        };
        if self.is_shadowed_root(&target)
            || self.is_rebound_target(&target)
            || !matches!(call_or_method_arguments(call).as_slice(), [source] if self.fact(source) == ValueFact::TrustedSource)
        {
            return;
        }
        if let Some(spec) = self.cooldowns.iter().find(|spec| {
            spec.resource == self.resource_name
                && spec.arm == target
                && self.guards.cooldown_table.as_deref()
                    == Some(format!("policy:{}", spec.check).as_str())
        }) {
            self.guards.cooldown_written_table = Some(format!("policy:{}", spec.check));
        }
    }

    pub(super) fn source_indexed_table(&self, expression: &Expression) -> Option<String> {
        match expression {
            Expression::Var(Var::Expression(variable)) => self.source_indexed_slot(variable),
            Expression::BinaryOperator { lhs, rhs, .. } => self
                .source_indexed_table(lhs)
                .or_else(|| self.source_indexed_table(rhs)),
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.source_indexed_table(expression),
            _ => None,
        }
    }

    pub(super) fn source_indexed_slot(
        &self,
        variable: &full_moon::ast::VarExpression,
    ) -> Option<String> {
        let mut path = variable_root_name(variable)?;
        if self
            .facts
            .get(&path)
            .is_some_and(|fact| fact.is_client_influenced())
        {
            return None;
        }
        let mut indexed = false;
        for suffix in variable.suffixes() {
            match suffix {
                Suffix::Index(full_moon::ast::Index::Dot { name, .. }) if !indexed => {
                    path.push('.');
                    path.push_str(&name.token().to_string());
                }
                Suffix::Index(full_moon::ast::Index::Brackets { expression, .. })
                    if !indexed && self.fact(expression) == ValueFact::TrustedSource =>
                {
                    indexed = true;
                }
                _ => return None,
            }
        }
        (indexed
            && !self
                .facts
                .get(&path)
                .is_some_and(|fact| fact.is_client_influenced())
            && !self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(path.split('.').next().unwrap_or(&path)))
            && !self
                .rebound_table_paths
                .iter()
                .any(|rebound| path == *rebound || path.starts_with(&format!("{rebound}."))))
        .then_some(path)
    }

    pub(super) fn invalidate_cooldown_path(&mut self, path: &str) {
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

    pub(super) fn is_future_timer_write(&self, value: &Expression) -> bool {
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

    pub(super) fn is_timer_value(&self, expression: &Expression) -> bool {
        match expression {
            Expression::Parentheses { expression, .. } => self.is_timer_value(expression),
            Expression::FunctionCall(call) => self.call_result_fact(call) == ValueFact::ServerTimer,
            Expression::Var(Var::Name(_)) => self.fact(expression) == ValueFact::ServerTimer,
            _ => false,
        }
    }
}
