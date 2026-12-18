//! Validation that stops the handler instead of returning: `assert(cond)`,
//! a branch that ends in `error(...)`, and range checks written in any
//! form the condition logic can prove, plus clamp functions that policies
//! declare.

use std::cell::RefCell;

use full_moon::ast::{BinOp, Block, Expression, FunctionBody, FunctionCall, Parameter, Stmt, Var};

use super::{
    FlowVisitor, ValueFact,
    syntax::{
        block_binds_name, block_returns, call_or_method_arguments, call_or_method_target,
        condition_proves, static_number, static_truth, without_parentheses,
    },
};

/// Which side of a range a comparison bounds.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    Lower,
    Upper,
}

impl FlowVisitor<'_> {
    /// Whether `name` is the standard library function of that name here,
    /// not a local or a replacement.
    fn is_builtin(&self, name: &str) -> bool {
        !self.is_shadowed_root(name)
            && !self.local_names.contains(name)
            && !self.is_rebound_target(name)
    }

    /// Applies a call statement that may stop the handler: `error(...)`
    /// ends the path, and `assert(cond, ...)` continues only where `cond`
    /// holds, as `if not cond then error() end` would.
    pub(super) fn apply_stopping_call(&mut self, call: &FunctionCall) {
        match call_or_method_target(call).as_deref() {
            Some("error") if self.is_builtin("error") => {
                self.end_state_path();
                self.terminated = true;
            }
            Some("assert") if self.is_builtin("assert") => {
                // A failed assertion ends the event here.
                self.end_state_path();
                let arguments = call_or_method_arguments(call);
                let Some(condition) = arguments.first() else {
                    // `assert()` raises "value expected".
                    self.terminated = true;
                    return;
                };
                if static_truth(condition) == Some(false) {
                    self.terminated = true;
                    return;
                }
                self.record_condition_guard(condition, true);
                self.mark_server_listed_keys(condition, true);
                self.mark_bounded_by_condition(condition, true);
            }
            _ => {}
        }
    }

    /// Adopts what a helper with no `return` proved about the arguments
    /// it was called with, as `validateAmount(amount)` raising an error
    /// unless the amount is in range: its end is its only normal exit, so
    /// the caller continues only where the helper's checks held. A
    /// parameter the helper assigns or redeclares proves nothing about the
    /// caller's value.
    pub(super) fn adopt_helper_validation(
        &mut self,
        helper: &FunctionBody,
        child_facts: &std::collections::HashMap<String, ValueFact>,
        [authorization, ace_privilege, distance]: [bool; 3],
        call: &FunctionCall,
    ) {
        for (parameter, argument) in helper
            .parameters()
            .iter()
            .zip(call_or_method_arguments(call))
        {
            let (Parameter::Name(parameter), Expression::Var(Var::Name(argument))) =
                (parameter, without_parentheses(argument))
            else {
                continue;
            };
            let (parameter, argument) =
                (parameter.token().to_string(), argument.token().to_string());
            if self.facts.get(&argument) == Some(&ValueFact::ClientControlled)
                && child_facts.get(&parameter) == Some(&ValueFact::Bounded)
                && !block_binds_name(helper.block(), &parameter)
            {
                // A narrowing, not an assignment: the value is the same.
                self.facts.insert(argument, ValueFact::Bounded);
            }
        }
        self.guards.authorization |= authorization;
        self.guards.ace_privilege |= ace_privilege;
        self.guards.distance |= distance;
    }

    /// Whether every path through `block` leaves the handler: it ends in
    /// `return` or in a call to `error`.
    pub(super) fn block_diverges(&self, block: &Block) -> bool {
        block_returns(block)
            || (block.last_stmt().is_none()
                && matches!(block.stmts().last(), Some(Stmt::FunctionCall(call))
                    if call_or_method_target(call).as_deref() == Some("error")
                        && self.is_builtin("error")))
    }

    /// Narrows client values that the condition, with `truth`, proves to be
    /// numbers within static bounds, such as `amount` after `if type(amount)
    /// ~= 'number' or amount < 1 or amount > 100 then return end` or
    /// `assert(type(amount) == 'number' and amount >= 1 and amount <= 100)`.
    pub(super) fn mark_bounded_by_condition(&mut self, condition: &Expression, truth: bool) {
        let client_names = self
            .facts
            .iter()
            .filter(|(name, fact)| {
                **fact == ValueFact::ClientControlled && !name.contains(['.', '['])
            })
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        for name in client_names {
            if self.condition_bounds(condition, truth, &name)
                || condition_proves(condition, truth, &|atom, holds| {
                    self.helper_call_bounds(atom, holds, &name)
                })
            {
                // A narrowing, not an assignment: the value is the same.
                self.facts.insert(name, ValueFact::Bounded);
            } else if self.condition_proves_number(condition, truth, &name) {
                // A later range check bounds a value known to be a number.
                self.guards.number_locals.insert(name);
            }
        }
    }

    fn condition_proves_number(&self, condition: &Expression, truth: bool, name: &str) -> bool {
        condition_proves(condition, truth, &|atom, holds| {
            number_type_atom(atom, name) == Some(holds)
        })
    }

    /// Whether `atom`, with the truth `holds`, is a call to a helper that
    /// proves its argument `name` a number within static bounds: every
    /// return with that truth either returns a condition that bounds the
    /// parameter, as `return type(value) == 'number' and value >= 1 and value
    /// <= 100`, or follows checks that did, as `return true` after `if value
    /// < 1 or value > 100 then return false end`. A helper that assigns the
    /// parameter proves nothing about the caller's value.
    fn helper_call_bounds(&self, atom: &Expression, holds: bool, name: &str) -> bool {
        let Expression::FunctionCall(call) = without_parentheses(atom) else {
            return false;
        };
        if matches!(
            call.suffixes().last(),
            Some(full_moon::ast::Suffix::Call(
                full_moon::ast::Call::MethodCall(_)
            ))
        ) {
            return false;
        }
        let Some(index) = call_or_method_arguments(call).iter().position(|argument| {
            matches!(without_parentheses(argument), Expression::Var(Var::Name(argument))
                if argument.token().to_string() == name)
        }) else {
            return false;
        };
        let Some(parameter) = self.callee_parameter(call, index) else {
            return false;
        };
        self.helper_call_find(atom, holds, &|helper, returned| {
            (helper.facts.get(&parameter) == Some(&ValueFact::Bounded)
                || returned
                    .is_some_and(|returned| helper.condition_bounds(returned, holds, &parameter)))
            .then_some(())
        })
        .is_some()
    }

    fn condition_bounds(&self, condition: &Expression, truth: bool, name: &str) -> bool {
        let is_number = self.guards.number_locals.contains(name)
            || self.condition_proves_number(condition, truth, name);
        if !is_number {
            return false;
        }
        let candidates = RefCell::new(Vec::new());
        condition_proves(condition, truth, &|atom, _| {
            for holds in [true, false] {
                if let Some(bound) = bound_atom(atom, name, holds) {
                    candidates.borrow_mut().push(bound);
                }
            }
            false
        });
        let proven = candidates
            .into_inner()
            .into_iter()
            .filter(|bound| {
                condition_proves(condition, truth, &|atom, holds| {
                    bound_atom(atom, name, holds) == Some(*bound)
                })
            })
            .collect::<Vec<_>>();
        proven.iter().any(|(low, side)| {
            *side == Side::Lower
                && proven
                    .iter()
                    .any(|(high, side)| *side == Side::Upper && low < high)
        })
    }

    /// The value of a call to a clamp a policy declares, such as ox_lib's
    /// `lib.math.clamp(value, lower, upper)`, with static finite bounds: a
    /// client value comes back within them.
    pub(super) fn clamp_result(
        &self,
        target: &str,
        arguments: &[&Expression],
    ) -> Option<ValueFact> {
        let clamp = self.policy.clamp(target)?;
        let root = target.split(['.', ':']).next().unwrap_or(target);
        if !self.is_builtin(root) {
            return None;
        }
        let bound = |index: usize| {
            arguments
                .get(index)
                .and_then(|argument| static_number(argument))
                .filter(|bound| bound.is_finite())
        };
        let value = arguments.get(clamp.arguments.value())?;
        (self.fact(value).is_client_influenced()
            && bound(clamp.arguments.lower()).is_some()
            && bound(clamp.arguments.upper()).is_some())
        .then_some(ValueFact::Bounded)
    }
}

/// Whether the atom is `type(name) == 'number'` (`Some(true)`) or
/// `type(name) ~= 'number'` (`Some(false)`), either way round.
fn number_type_atom(atom: &Expression, name: &str) -> Option<bool> {
    let Expression::BinaryOperator { lhs, binop, rhs } = without_parentheses(atom) else {
        return None;
    };
    let is_type_call = |side: &Expression| {
        let Expression::FunctionCall(call) = without_parentheses(side) else {
            return false;
        };
        call_or_method_target(call).as_deref() == Some("type")
            && matches!(call_or_method_arguments(call).as_slice(),
                [Expression::Var(Var::Name(argument))] if argument.token().to_string() == name)
    };
    let is_number_literal = |side: &Expression| {
        matches!(without_parentheses(side), Expression::String(_))
            && matches!(side.to_string().trim(), "'number'" | "\"number\"")
    };
    if !((is_type_call(lhs) && is_number_literal(rhs))
        || (is_type_call(rhs) && is_number_literal(lhs)))
    {
        return None;
    }
    match binop {
        BinOp::TwoEqual(_) => Some(true),
        BinOp::TildeEqual(_) => Some(false),
        _ => None,
    }
}

/// The bound an atom with this truth proves for `name`: `name >= n`
/// holding, or `name < n` failing, proves a lower bound `n`, and so on.
fn bound_atom(atom: &Expression, name: &str, holds: bool) -> Option<(f64, Side)> {
    let Expression::BinaryOperator { lhs, binop, rhs } = without_parentheses(atom) else {
        return None;
    };
    let is_name = |side: &Expression| {
        matches!(without_parentheses(side), Expression::Var(Var::Name(value))
            if value.token().to_string() == name)
    };
    let number = |side: &Expression| static_number(side).filter(|value| value.is_finite());
    // Normalized to `name OP bound`: with the name on the right, `<` reads
    // as `>`.
    let (bound, greater) = match (is_name(lhs), is_name(rhs)) {
        (true, false) => (
            number(rhs)?,
            matches!(binop, BinOp::GreaterThan(_) | BinOp::GreaterThanEqual(_)),
        ),
        (false, true) => (
            number(lhs)?,
            matches!(binop, BinOp::LessThan(_) | BinOp::LessThanEqual(_)),
        ),
        _ => return None,
    };
    if !matches!(
        binop,
        BinOp::GreaterThan(_)
            | BinOp::GreaterThanEqual(_)
            | BinOp::LessThan(_)
            | BinOp::LessThanEqual(_)
    ) {
        return None;
    }
    Some((
        bound,
        if greater == holds {
            Side::Lower
        } else {
            Side::Upper
        },
    ))
}
