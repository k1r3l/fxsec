//! State kept across events in tables indexed by the triggering player, as
//! in a job that one event starts and another finishes:
//!
//! ```lua
//! RegisterNetEvent('job:start', function()
//!   -- cooldown and distance checks
//!   ActiveJobs[source] = true
//! end)
//! RegisterNetEvent('job:finish', function()
//!   if not ActiveJobs[source] then return end
//!   ActiveJobs[source] = nil
//!   AddMoney(source, 'cash', Config.reward)
//! end)
//! ```
//!
//! The finishing event pays only once per start, so it is as protected as
//! the start. A reward on a path that checked an entry for the triggering
//! player and then cleared it, before any yield, is held back; after every
//! handler is analyzed it is dropped if every assignment that can set an
//! entry of the table was analyzed and was itself protected, directly or
//! through the entry of another such table. Anything else reports it.

use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap, HashSet},
    path::PathBuf,
};

use full_moon::ast::{BinOp, Expression, Var};

use super::{
    FlowVisitor, ValueFact,
    syntax::{condition_proves, without_parentheses},
};
use crate::analysis::Finding;
use crate::analysis::rules::network_event_authorization::model::{
    Site, StateTables, clears_entry, indexed_table, site_of,
};

/// What the analyses of all handlers of a resource share.
#[derive(Default)]
pub(super) struct SharedState {
    /// Reads of the global `source` after the handler may have yielded, by
    /// file, line and column.
    pub(super) stale_source_reads: RefCell<BTreeSet<(PathBuf, usize, usize)>>,
    /// For each analyzed assignment that sets an entry, the tables whose
    /// cleared entry protected it: empty when other guards did, and `None`
    /// when nothing did. An assignment analyzed more than once needs all of
    /// them.
    state_arms: RefCell<HashMap<Site, Option<BTreeSet<String>>>>,
    /// Rewards held back, and the table whose entry their path cleared.
    deferred: RefCell<Vec<(Finding, String)>>,
    /// Rewards paid after an entry was checked but before it was cleared,
    /// and the table of the entry.
    awaiting: RefCell<Vec<(Finding, String)>>,
    /// Indexes into `awaiting` of rewards some path cleared the entry
    /// after, and of rewards some path left without clearing it.
    cleared: RefCell<HashSet<usize>>,
    uncleared: RefCell<HashSet<usize>>,
}

impl SharedState {
    /// Holds back, like a reward paid after the clear, each reward whose
    /// entry every path cleared before leaving the event, and returns the
    /// others.
    pub(super) fn settle_awaiting_rewards(&self) -> Vec<Finding> {
        let cleared = self.cleared.borrow();
        let uncleared = self.uncleared.borrow();
        let mut reported = Vec::new();
        for (index, (finding, table)) in self.awaiting.take().into_iter().enumerate() {
            if cleared.contains(&index) && !uncleared.contains(&index) {
                self.deferred.borrow_mut().push((finding, table));
            } else {
                reported.push(finding);
            }
        }
        reported
    }

    /// The held-back rewards whose table is not protected at every place
    /// that sets an entry.
    pub(super) fn unprotected_rewards(&self, tables: &StateTables) -> Vec<Finding> {
        let arms = self.state_arms.borrow();
        self.deferred
            .take()
            .into_iter()
            .filter(|(_, table)| !table_is_protected(table, tables, &arms, &mut HashSet::new()))
            .map(|(finding, _)| finding)
            .collect()
    }
}

fn table_is_protected(
    table: &str,
    tables: &StateTables,
    arms: &HashMap<Site, Option<BTreeSet<String>>>,
    visiting: &mut HashSet<String>,
) -> bool {
    if !visiting.insert(table.to_owned()) {
        // A cycle never reaches a protected start.
        return false;
    }
    let protected = tables.arm_sites(table).is_some_and(|sites| {
        !sites.is_empty()
            && sites.iter().all(|site| {
                arms.get(site).is_some_and(|via| {
                    via.as_ref().is_some_and(|via| {
                        via.iter()
                            .all(|other| table_is_protected(other, tables, arms, visiting))
                    })
                })
            })
    });
    visiting.remove(table);
    protected
}

impl FlowVisitor<'_> {
    /// Notes that the current path leaves the event, yields, or may raise
    /// an error: rewards still waiting for their entry to be cleared will
    /// not see it cleared in time.
    pub(super) fn end_state_path(&mut self) {
        let awaiting = std::mem::take(&mut self.guards.state_awaiting);
        self.shared.uncleared.borrow_mut().extend(awaiting);
    }

    /// Records `local job = ActiveJobs[src]`.
    pub(super) fn record_state_entry_local(&mut self, name: &str, value: &Expression) {
        if let Expression::Var(variable) = without_parentheses(value)
            && let Some(table) = self.player_entry(variable)
        {
            self.guards
                .state_entry_locals
                .insert(name.to_owned(), table);
        }
    }

    /// The table whose entry for the triggering player `variable` reads:
    /// `T[src]`, or a local bound to it.
    fn entry_table(&self, variable: &Var) -> Option<String> {
        match variable {
            Var::Name(name) => self
                .guards
                .state_entry_locals
                .get(&name.token().to_string())
                .cloned(),
            _ => self.player_entry(variable),
        }
    }

    /// The table of an entry the condition indexes further whenever it is
    /// evaluated, as `ActiveJobs[src].stage` in `ActiveJobs[src].stage ~=
    /// 2`: indexing a missing entry raises an error, so past the condition
    /// the entry exists.
    fn always_indexed_entry(&self, expression: &Expression) -> Option<String> {
        match expression {
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.always_indexed_entry(expression),
            Expression::BinaryOperator {
                lhs,
                binop: BinOp::And(_) | BinOp::Or(_),
                ..
            } => self.always_indexed_entry(lhs),
            Expression::BinaryOperator { lhs, rhs, .. } => self
                .always_indexed_entry(lhs)
                .or_else(|| self.always_indexed_entry(rhs)),
            Expression::Var(Var::Expression(variable)) => {
                let full_moon::ast::Prefix::Name(root) = variable.prefix() else {
                    return None;
                };
                let suffixes = variable.suffixes().collect::<Vec<_>>();
                let root = root.token().to_string();
                if let Some(table) = self.guards.state_entry_locals.get(&root) {
                    return (!suffixes.is_empty()).then(|| table.clone());
                }
                // `T[src]` followed by at least one more index.
                let [first, _, ..] = suffixes.as_slice() else {
                    return None;
                };
                let full_moon::ast::Suffix::Index(full_moon::ast::Index::Brackets {
                    expression: key,
                    ..
                }) = first
                else {
                    return None;
                };
                (self.fact(key) == ValueFact::TrustedSource
                    && !self.parameter_names.contains(&root)
                    && !self
                        .local_scopes
                        .iter()
                        .any(|scope| scope.contains_key(&root)))
                .then_some(root)
            }
            _ => None,
        }
    }

    /// Notes the table a condition proves holds an entry for the
    /// triggering player on the path where it has `truth`.
    pub(super) fn record_state_token(&mut self, condition: &Expression, truth: bool) {
        let candidates = RefCell::new(Vec::new());
        condition_proves(condition, truth, &|atom, _| {
            if let Some(table) = self
                .state_entry_atom(atom, true)
                .or_else(|| self.state_entry_atom(atom, false))
            {
                candidates.borrow_mut().push(table);
            }
            false
        });
        if let Some(table) = candidates.into_inner().into_iter().find(|table| {
            condition_proves(condition, truth, &|atom, holds| {
                self.state_entry_atom(atom, holds).as_ref() == Some(table)
            })
        }) {
            self.guards.state_token = Some(table);
            self.guards.state_consumed = None;
        } else if let Some(table) = self.always_indexed_entry(condition)
            && self.guards.state_token.as_ref() != Some(&table)
        {
            self.guards.state_token = Some(table);
            self.guards.state_consumed = None;
        } else if let Some(table) = self.helper_consumed_entry(condition, truth) {
            // The helper checked the entry and cleared it before returning.
            self.guards.state_token = Some(table.clone());
            self.guards.state_consumed = Some(table);
        }
    }

    /// The table whose entry for the triggering player a helper used as
    /// the condition checked and then cleared on every return the
    /// condition with `truth` continues from, as `consumeJob` in `if not
    /// consumeJob(src) then return end` when it returns true only after
    /// `ActiveJobs[src] = nil`. A table local to another file than the
    /// caller's is not the caller's table, so it is not credited.
    fn helper_consumed_entry(&self, condition: &Expression, truth: bool) -> Option<String> {
        let candidates = RefCell::new(Vec::new());
        let find = |atom: &Expression, holds: bool| {
            self.helper_call_find(atom, holds, &|helper, _| {
                let table = helper.guards.state_credit()?.to_owned();
                (helper.path == self.path
                    || !(helper.local_names.contains(&table) || self.local_names.contains(&table)))
                .then_some(table)
            })
        };
        condition_proves(condition, truth, &|atom, _| {
            for holds in [true, false] {
                if let Some(table) = find(atom, holds) {
                    candidates.borrow_mut().push(table);
                }
            }
            false
        });
        candidates.into_inner().into_iter().find(|table| {
            condition_proves(condition, truth, &|atom, holds| {
                find(atom, holds).as_ref() == Some(table)
            })
        })
    }

    /// The table an atom with this truth proves holds a true value for the
    /// triggering player: `T[src]`, `T[src] ~= nil` or `T[src] == true`,
    /// either way round.
    fn state_entry_atom(&self, atom: &Expression, truth: bool) -> Option<String> {
        match without_parentheses(atom) {
            Expression::Var(variable) if truth => self.entry_table(variable),
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let (entry, other) = match (without_parentheses(lhs), without_parentheses(rhs)) {
                    (Expression::Var(variable), other) | (other, Expression::Var(variable))
                        if self.entry_table(variable).is_some() =>
                    {
                        (self.entry_table(variable)?, other)
                    }
                    _ => return None,
                };
                let Expression::Symbol(token) = other else {
                    return None;
                };
                let literal = token.token().to_string();
                let proves = match (binop, literal.as_str()) {
                    (BinOp::TildeEqual(_), "nil") | (BinOp::TwoEqual(_), "true") => truth,
                    (BinOp::TwoEqual(_), "nil") => !truth,
                    _ => false,
                };
                proves.then_some(entry)
            }
            _ => None,
        }
    }

    /// The table of `T[key]` when the key is the triggering player and `T`
    /// is not a local of the code being analyzed.
    fn player_entry(&self, variable: &Var) -> Option<String> {
        let (table, key) = indexed_table(variable)?;
        (self.fact(key) == ValueFact::TrustedSource
            && !self.parameter_names.contains(&table)
            && !self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(&table)))
        .then_some(table)
    }

    /// Records an assignment to `T[key]`: one that may store a true value
    /// is an arming site, protected by the current guards; one that clears
    /// the entry the path checked consumes it.
    pub(super) fn observe_state_write(&mut self, variable: &Var, value: Option<&Expression>) {
        let Some((table, _)) = indexed_table(variable) else {
            return;
        };
        let entry = self.player_entry(variable);
        if clears_entry(value) {
            if entry.is_some() && self.guards.state_token == entry {
                let awaiting = self.shared.awaiting.borrow();
                let cleared = self
                    .guards
                    .state_awaiting
                    .iter()
                    .copied()
                    .filter(|index| {
                        awaiting
                            .get(*index)
                            .is_some_and(|(_, waits)| *waits == table)
                    })
                    .collect::<Vec<_>>();
                drop(awaiting);
                for index in cleared {
                    self.guards.state_awaiting.remove(&index);
                    self.shared.cleared.borrow_mut().insert(index);
                }
                self.guards.state_consumed = entry;
            }
            return;
        }
        let via = if entry.is_none() {
            None
        } else if self.guards.reward_is_protected() {
            Some(BTreeSet::new())
        } else {
            self.guards
                .state_credit()
                .map(|table| BTreeSet::from([table.to_owned()]))
        };
        let mut arms = self.shared.state_arms.borrow_mut();
        let known = arms
            .entry(site_of(self.path, variable))
            .or_insert_with(|| via.clone());
        *known = match (known.take(), via) {
            (Some(mut left), Some(right)) => {
                left.extend(right);
                Some(left)
            }
            _ => None,
        };
        if self.guards.state_consumed.as_deref() == Some(table.as_str()) {
            self.guards.state_consumed = None;
        }
    }

    /// Reports a reward reachable without the guards it needs, or holds it
    /// back when the path consumed an entry of a cross-event table.
    pub(super) fn report_unguarded_reward(
        &mut self,
        node: &impl full_moon::node::Node,
        detail: &str,
    ) {
        let finding = self.finding(
            node,
            crate::analysis::Severity::Medium,
            "unguarded-reward",
            detail,
        );
        if let Some(table) = self.guards.state_credit() {
            let table = table.to_owned();
            self.shared.deferred.borrow_mut().push((finding, table));
        } else if let Some(table) = self.guards.state_token.clone() {
            // Checked but not yet cleared: credited only if the path clears
            // the entry before it leaves the event.
            let mut awaiting = self.shared.awaiting.borrow_mut();
            awaiting.push((finding, table));
            self.guards.state_awaiting.insert(awaiting.len() - 1);
        } else {
            self.findings.push(finding);
        }
    }
}
