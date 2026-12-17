//! Guards that conditions prove: authorization (job, group, ACE or a
//! framework permission), distance to a server position, and checks that
//! depend on client data.

use full_moon::ast::{BinOp, Expression, Suffix, UnOp, Var};

use super::{
    FlowVisitor, ValueFact,
    syntax::{
        bound_rejection, call_or_method_arguments, call_or_method_target, collect_or_terms,
        comparison_proves_not_greater, condition_proves, is_type_rejection, without_parentheses,
    },
};

impl FlowVisitor<'_> {
    pub(super) fn record_condition_guard(&mut self, condition: &Expression, truth: bool) {
        self.guards.client_controlled |= self.condition_uses_client_data(condition);
        self.guards.authorization |= self.condition_is_authorization(condition, !truth);
        self.guards.ace_privilege |= self.condition_is_ace_privilege(condition, !truth);
        self.apply_transaction_guard(condition, truth);
        self.guards.distance |= self.condition_is_distance(condition, !truth);
        if let Some(table) = self.condition_cooldown_table(condition, !truth) {
            self.guards.cooldown_table = Some(table);
        }
    }

    pub(super) fn condition_uses_client_data(&self, expression: &Expression) -> bool {
        if self.fact(expression).is_client_influenced() {
            return true;
        }
        match expression {
            Expression::FunctionCall(call) => call_or_method_arguments(call)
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

    pub(super) fn condition_is_authorization(
        &self,
        condition: &Expression,
        after_return: bool,
    ) -> bool {
        condition_proves(condition, !after_return, &|atom, truth| {
            self.trusted_ace_atom(atom, truth)
                || self.player_field_equals_literal(atom, truth, self.policy.player_job_fields())
                || self.player_field_equals_literal(atom, truth, self.policy.player_group_fields())
                || self.helper_call_proves(atom, truth, &|helper, returned| {
                    helper.condition_is_authorization(returned, false)
                })
        })
    }

    pub(super) fn condition_is_ace_privilege(
        &self,
        condition: &Expression,
        after_return: bool,
    ) -> bool {
        condition_proves(condition, !after_return, &|atom, truth| {
            self.trusted_ace_atom(atom, truth)
                || self.player_field_equals_literal(atom, truth, self.policy.player_group_fields())
                || self.helper_call_proves(atom, truth, &|helper, returned| {
                    helper.condition_is_ace_privilege(returned, false)
                })
        })
    }

    pub(super) fn trusted_ace_atom(&self, atom: &Expression, truth: bool) -> bool {
        let Expression::FunctionCall(call) = atom else {
            return false;
        };
        let Some(target) = call_or_method_target(call).map(|target| self.canonical_target(target))
        else {
            return false;
        };
        let (identity, permission) = if target == "IsPlayerAceAllowed" {
            (0, 1)
        } else if let Some(check) = self.policy.permission_check(&target) {
            (check.arguments.identity(), check.arguments.permission())
        } else {
            return false;
        };
        let arguments = call_or_method_arguments(call);
        truth
            && !self.is_shadowed_root(&target)
            && !self.is_rebound_target(&target)
            && arguments
                .get(identity)
                .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource)
            && matches!(arguments.get(permission), Some(Expression::String(_)))
    }

    pub(super) fn condition_is_distance(&self, condition: &Expression, after_return: bool) -> bool {
        condition_proves(condition, !after_return, &|atom, truth| {
            if self.helper_call_proves(atom, truth, &|helper, returned| {
                helper.condition_is_distance(returned, false)
            }) {
                return true;
            }
            if self.condition_uses_client_data(atom) {
                return false;
            }
            let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
                return false;
            };
            let left = self.has_server_distance(lhs);
            let right = self.has_server_distance(rhs);
            left != right && comparison_proves_not_greater(binop, truth, left)
        })
    }

    pub(super) fn has_server_distance(&self, expression: &Expression) -> bool {
        let Expression::UnaryOperator {
            unop: UnOp::Hash(_),
            expression,
        } = without_parentheses(expression)
        else {
            return false;
        };
        let Expression::BinaryOperator {
            lhs,
            binop: BinOp::Minus(_),
            rhs,
        } = without_parentheses(expression)
        else {
            return false;
        };
        let left = self.is_server_coordinate_value(lhs);
        let right = self.is_server_coordinate_value(rhs);
        let other = if left { rhs } else { lhs };
        left != right
            && matches!(
                self.fact(other),
                ValueFact::ServerDerived
                    | ValueFact::ServerConfigured
                    | ValueFact::ServerCoordinates
            )
    }

    pub(super) fn is_server_coordinate_value(&self, expression: &Expression) -> bool {
        match without_parentheses(expression) {
            Expression::FunctionCall(call) => {
                self.call_result_fact(call) == ValueFact::ServerCoordinates
            }
            Expression::Var(Var::Name(_)) => self.fact(expression) == ValueFact::ServerCoordinates,
            _ => false,
        }
    }

    pub(super) fn mark_bounded_client_values(&mut self, condition: &Expression) {
        let mut terms = Vec::new();
        collect_or_terms(condition, &mut terms);
        let bounded = self
            .facts
            .iter()
            .filter(|(name, fact)| {
                if **fact != ValueFact::ClientControlled
                    || !terms.iter().any(|term| is_type_rejection(term, name))
                {
                    return false;
                }
                let lower = terms
                    .iter()
                    .find_map(|term| bound_rejection(term, name, true));
                let upper = terms
                    .iter()
                    .find_map(|term| bound_rejection(term, name, false));
                matches!((lower, upper), (Some(lower), Some(upper)) if lower < upper)
            })
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        for name in bounded {
            self.bind(name, ValueFact::Bounded);
        }
    }
}
