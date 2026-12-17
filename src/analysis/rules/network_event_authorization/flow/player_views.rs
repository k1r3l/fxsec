//! Fields of a server-side player object, such as its job or group, read
//! directly or through locals bound to part of the object.

use full_moon::ast::{BinOp, Expression};

use super::{FlowVisitor, ValueFact, state::PlayerView, syntax::static_accessor_path};

/// Whether the handler wrote the player field or one of its parents, so the
/// value no longer comes from the framework. A getter such as `getJob()` may
/// return any field of the player object, so for a path through a getter
/// every write below the player counts, and a write through a getter's
/// result counts for every field.
fn player_field_was_written(
    facts: &std::collections::HashMap<String, ValueFact>,
    player: &str,
    field: &str,
) -> bool {
    let prefix = format!("{player}.");
    if field.contains("()") {
        return facts.keys().any(|path| path.starts_with(&prefix));
    }
    if facts
        .keys()
        .any(|path| path.starts_with(&prefix) && path.contains("()"))
    {
        return true;
    }
    let mut path = player.to_owned();
    field.split('.').any(|part| {
        path.push('.');
        path.push_str(part);
        facts.contains_key(&path)
    })
}

impl FlowVisitor<'_> {
    /// Resolves a static accessor path to a server-side player and the path
    /// below it, through names bound to part of a player object:
    /// `job.name` after `local job = xPlayer.getJob()` resolves to
    /// `xPlayer` and `getJob().name`.
    pub(super) fn resolve_player_path(&self, path: &str) -> Option<(String, String)> {
        let (root, rest) = match path.split_once('.') {
            Some((root, rest)) => (root, Some(rest)),
            None => (path, None),
        };
        if let Some(view) = self.guards.player_views.get(root) {
            let below = match rest {
                Some(rest) => format!("{}.{rest}", view.path),
                None => view.path.clone(),
            };
            return Some((view.player.clone(), below));
        }
        if self.facts.get(root) != Some(&ValueFact::ServerPlayer) {
            return None;
        }
        rest.map(|rest| (root.to_owned(), rest.to_owned()))
    }

    /// Records that `name` holds part of a server-side player object on the
    /// path to a configured job or group field, so a later check of `name`
    /// still reads the framework's value.
    pub(super) fn record_player_view(&mut self, name: &str, expression: &Expression) {
        let Some((player, path)) =
            static_accessor_path(expression).and_then(|path| self.resolve_player_path(&path))
        else {
            return;
        };
        let leads_to_field = self
            .policy
            .player_job_fields()
            .iter()
            .chain(self.policy.player_group_fields())
            .any(|field| *field == path || field.starts_with(&format!("{path}.")));
        if leads_to_field && player != name {
            self.guards
                .player_views
                .insert(name.to_owned(), PlayerView { player, path });
        }
    }

    /// Forgets views held by `name` and views of a player bound to `name`.
    pub(super) fn invalidate_player_views(&mut self, name: &str) {
        self.guards
            .player_views
            .retain(|view_name, view| view_name != name && view.player != name);
    }

    /// Records a write through a view as a write below its player, since the
    /// view shares the player's table: `job.name = 'police'` after
    /// `local job = xPlayer.getJob()` changes the player's job.
    pub(super) fn record_player_view_write(&mut self, path: &str) {
        let (root, rest) = match path.split_once('.') {
            Some((root, rest)) => (root, Some(rest)),
            None => (path, None),
        };
        let Some(view) = self.guards.player_views.get(root) else {
            return;
        };
        let written = match rest {
            Some(rest) => format!("{}.{}.{rest}", view.player, view.path),
            None => format!("{}.{}", view.player, view.path),
        };
        self.facts.insert(written, ValueFact::Unknown);
    }

    /// Whether an atom proves that a configured field of the triggering
    /// client's player object equals a fixed string, as in
    /// `xPlayer.job.name == 'police'`, `xPlayer.getGroup() ~= 'admin'` after
    /// a return, or `job.name == 'police'` after `local job = xPlayer.getJob()`.
    pub(super) fn player_field_equals_literal(
        &self,
        atom: &Expression,
        truth: bool,
        fields: &[String],
    ) -> bool {
        let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
            return false;
        };
        let Some((player, path)) =
            static_accessor_path(lhs).and_then(|path| self.resolve_player_path(&path))
        else {
            return false;
        };
        fields
            .iter()
            .any(|field| *field == path && !player_field_was_written(&self.facts, &player, field))
            && matches!(&**rhs, Expression::String(_))
            && matches!(
                (binop, truth),
                (BinOp::TwoEqual(_), true) | (BinOp::TildeEqual(_), false)
            )
    }
}
