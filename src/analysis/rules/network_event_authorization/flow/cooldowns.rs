//! Cooldowns: tables indexed by the triggering client that are checked against
//! a server clock (`GetGameTimer()` or `os.time()`) and then armed. A table
//! holds either the time the cooldown ends (`cd[src] = now + delay`, checked
//! with `cd[src] > now`) or the time of the last use (`cd[src] = now`,
//! checked with `now - cd[src] < delay`). The two are not interchangeable,
//! so the guard key of a last-use table carries an `elapsed:` prefix.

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
        // `cd[src] <= now` in any spelling, for a table of end times.
        let expiry_atom = |atom: &Expression, truth: bool, table: &str, check: bool| {
            let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
                return false;
            };
            let left = self.source_indexed_table(lhs).as_deref() == Some(table);
            let right = self.source_indexed_table(rhs).as_deref() == Some(table);
            let left_timer = self.is_timer_value(lhs);
            let right_timer = self.is_timer_value(rhs);
            ((left && right_timer && !right && !left_timer)
                || (right && left_timer && !left && !right_timer))
                && (!check || comparison_proves_not_greater(binop, truth, left))
        };
        if let Some(table) = self.source_indexed_table(condition)
            && {
                // An unset entry is a cooldown that was never armed, as in
                // `if cd[src] and cd[src] > now then return end`, once the
                // condition shows the table holds end times.
                let compares = std::cell::Cell::new(false);
                condition_proves(condition, true, &|atom, _| {
                    compares.set(compares.get() || expiry_atom(atom, true, &table, false));
                    false
                });
                let compares = compares.get();
                condition_proves(condition, !after_return, &|atom, truth| {
                    (compares
                        && !truth
                        && matches!(without_parentheses(atom), Expression::Var(Var::Expression(variable))
                            if self.source_indexed_slot(variable).as_deref() == Some(table.as_str())))
                        || expiry_atom(atom, truth, &table, true)
                })
            }
        {
            return Some(table);
        }
        if let Some(table) = self.source_indexed_table(condition)
            && condition_proves(condition, !after_return, &|atom, truth| {
                self.proves_elapsed_cooldown(atom, truth, &table)
            })
        {
            return Some(elapsed_cooldown(&table));
        }
        if let Some(table) = self.helper_cooldown_table(condition, !after_return) {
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
        let invalidates = |key: &Option<String>| {
            key.as_deref()
                .map(cooldown_slot)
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

    /// The cooldown a helper checks, as in `if onCooldown(src) then return
    /// end` with a helper that returns `lastUse[src] and os.time() -
    /// lastUse[src] < 60`. A helper of another file is accepted only for a
    /// table that is global in both files, because a table name local to
    /// either file names a table the other cannot reach.
    fn helper_cooldown_table(&self, condition: &Expression, truth: bool) -> Option<String> {
        let (call, truth) = match without_parentheses(condition) {
            Expression::UnaryOperator {
                unop: full_moon::ast::UnOp::Not(_),
                expression,
            } => (without_parentheses(expression), !truth),
            call => (call, truth),
        };
        if !matches!(call, Expression::FunctionCall(_)) {
            return None;
        }
        self.helper_call_find(call, truth, &|helper, returned| {
            let table = returned
                .and_then(|returned| helper.condition_cooldown_table(returned, !truth))
                .or_else(|| helper.guards.cooldown_table.clone())?;
            if helper.path != self.path && !table.starts_with("policy:") {
                let slot = cooldown_slot(&table);
                let root = slot.split('.').next().unwrap_or(slot);
                if helper.local_names.contains(root) || self.local_names.contains(root) {
                    return None;
                }
            }
            Some(table)
        })
    }

    /// The cooldown a helper used as the condition both checks and arms on
    /// every return the condition with `truth` continues from, as
    /// `isOnCooldown` in `if isOnCooldown(src) then return end` when it
    /// returns false only after `cd[src] = GetGameTimer() + 5000`. The
    /// helper may keep the table private to its file: the caller cannot
    /// reach it, so its key names the helper's file.
    pub(super) fn helper_armed_cooldown(
        &self,
        condition: &Expression,
        truth: bool,
    ) -> Option<String> {
        let (call, truth) = match without_parentheses(condition) {
            Expression::UnaryOperator {
                unop: full_moon::ast::UnOp::Not(_),
                expression,
            } => (without_parentheses(expression), !truth),
            call => (call, truth),
        };
        if !matches!(call, Expression::FunctionCall(_)) {
            return None;
        }
        self.helper_call_find(call, truth, &|helper, _| {
            let table = helper.guards.cooldown_table.clone()?;
            if helper.guards.cooldown_written_table.as_ref() != Some(&table) {
                return None;
            }
            if helper.path == self.path || table.starts_with("policy:") {
                return Some(table);
            }
            let slot = cooldown_slot(&table);
            let root = slot.split('.').next().unwrap_or(slot);
            if !(helper.local_names.contains(root) || self.local_names.contains(root)) {
                return Some(table);
            }
            let private = format!("{}::{slot}", helper.path.display());
            Some(if table.starts_with("elapsed:") {
                elapsed_cooldown(&private)
            } else {
                private
            })
        })
    }

    /// Whether `atom` with the given truth proves that the last use stored
    /// in `table` is at least a fixed delay ago: `now - cd[src] >= delay`,
    /// in any spelling of the comparison, or `cd[src]` unset.
    fn proves_elapsed_cooldown(&self, atom: &Expression, truth: bool, table: &str) -> bool {
        let atom = without_parentheses(atom);
        if !truth
            && let Expression::Var(Var::Expression(variable)) = atom
            && self.source_indexed_slot(variable).as_deref() == Some(table)
        {
            return true;
        }
        let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
            return false;
        };
        let is_delay = |side: &Expression| {
            static_number(side).is_some_and(|delay| delay.is_finite() && delay > 0.0)
        };
        let (elapsed_on_left, elapsed) = if is_delay(rhs) {
            (true, lhs.as_ref())
        } else if is_delay(lhs) {
            (false, rhs.as_ref())
        } else {
            return false;
        };
        let Expression::BinaryOperator {
            lhs: now,
            binop: BinOp::Minus(_),
            rhs: last,
        } = without_parentheses(elapsed)
        else {
            return false;
        };
        self.is_timer_value(now)
            && matches!(without_parentheses(last), Expression::Var(Var::Expression(variable))
                if self.source_indexed_slot(variable).as_deref() == Some(table))
            // `elapsed >= delay` is `delay <= elapsed`.
            && comparison_proves_not_greater(binop, truth, !elapsed_on_left)
    }
}

/// The guard key of a table holding the time of the last use.
pub(super) fn elapsed_cooldown(slot: &str) -> String {
    format!("elapsed:{slot}")
}

/// The table path a cooldown guard key names.
pub(super) fn cooldown_slot(key: &str) -> &str {
    key.strip_prefix("elapsed:").unwrap_or(key)
}
