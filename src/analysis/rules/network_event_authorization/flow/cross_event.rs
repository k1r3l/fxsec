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
}

impl SharedState {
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
        }
    }

    /// The table an atom with this truth proves holds a true value for the
    /// triggering player: `T[src]`, `T[src] ~= nil` or `T[src] == true`,
    /// either way round.
    fn state_entry_atom(&self, atom: &Expression, truth: bool) -> Option<String> {
        match without_parentheses(atom) {
            Expression::Var(variable) if truth => self.player_entry(variable),
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let (entry, other) = match (without_parentheses(lhs), without_parentheses(rhs)) {
                    (Expression::Var(variable), other) | (other, Expression::Var(variable))
                        if self.player_entry(variable).is_some() =>
                    {
                        (self.player_entry(variable)?, other)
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
        match self.guards.state_credit() {
            Some(table) => {
                let table = table.to_owned();
                self.shared.deferred.borrow_mut().push((finding, table));
            }
            None => self.findings.push(finding),
        }
    }
}
