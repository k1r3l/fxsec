//! Local scopes and rebinding: which names a handler shadows with locals or
//! parameters, and which global or table paths it replaces, so a call through
//! them is no longer the native or framework call its name suggests.

use std::collections::HashSet;

use full_moon::ast::Expression;

use super::{FlowVisitor, ValueFact};

impl FlowVisitor<'_> {
    pub(super) fn bind_local(&mut self, name: String, fact: ValueFact) {
        if self
            .local_scopes
            .last()
            .is_some_and(|scope| !scope.contains_key(&name))
        {
            let prefix = format!("{name}.");
            let previous = self
                .definitely_rebound_paths
                .iter()
                .filter(|path| *path == &name || path.starts_with(&prefix))
                .cloned()
                .collect();
            self.local_rebound_scopes
                .last_mut()
                .expect("local rebound scope")
                .insert(name.clone(), previous);
            self.definitely_rebound_paths
                .retain(|path| path != &name && !path.starts_with(&prefix));
        }
        if let Some(scope) = self.local_scopes.last_mut() {
            scope
                .entry(name.clone())
                .or_insert_with(|| self.facts.get(&name).copied());
            let prefix = format!("{name}.");
            for (key, value) in self
                .facts
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
            {
                scope.entry(key.clone()).or_insert(Some(*value));
            }
        }
        self.bind(name, fact);
    }

    pub(super) fn exit_scope(&mut self) {
        let saved_rebounds = self
            .local_rebound_scopes
            .pop()
            .expect("local rebound scope");
        for (name, previous) in self.local_scopes.pop().expect("block scope") {
            if let Some(saved) = saved_rebounds.get(&name) {
                let prefix = format!("{name}.");
                self.definitely_rebound_paths
                    .retain(|path| path != &name && !path.starts_with(&prefix));
                self.definitely_rebound_paths.extend(saved.iter().cloned());
            }
            self.invalidate_purchase_name(&name);
            self.guards.state_entry_locals.remove(&name);
            self.guards.state_bag_locals.remove(&name);
            self.guards.number_locals.remove(&name);
            // A function declared in the block is out of scope; the name now
            // holds what it held before, which the flow does not follow.
            self.local_functions.remove(&name);
            self.invalidate_player_views(&name);
            self.invalidate_count_local(&name);
            self.guards.distance_locals.remove(&name);
            self.forget_entity_local(&name);
            self.invalidate_cooldown_path(&name);
            if let Some(previous) = previous {
                self.facts.insert(name, previous);
            } else {
                self.facts.remove(&name);
            }
        }
    }

    pub(super) fn is_shadowed_root(&self, target: &str) -> bool {
        let root = target.split('.').next().unwrap_or(target);
        if self
            .policy
            .player_method(target)
            .is_some_and(|(receiver, _)| self.is_player_receiver(receiver))
        {
            return false;
        }
        self.parameter_names.contains(root)
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
    }

    pub(super) fn is_rebound_target(&self, target: &str) -> bool {
        Self::paths_rebind_target(&self.rebound_table_paths, target)
    }

    pub(super) fn is_definitely_rebound_target(&self, target: &str) -> bool {
        Self::paths_rebind_target(&self.definitely_rebound_paths, target)
    }

    pub(super) fn is_local_path(&self, path: &str) -> bool {
        let root = path.split('.').next().unwrap_or(path);
        self.parameter_names.contains(root)
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
    }

    pub(super) fn paths_rebind_target(paths: &HashSet<String>, target: &str) -> bool {
        let mut candidate = target;
        loop {
            if paths.contains(candidate) {
                return true;
            }
            let Some((parent, _)) = candidate.rsplit_once('.') else {
                return false;
            };
            candidate = parent;
        }
    }

    pub(super) fn intersect_rebound_paths(
        left: HashSet<String>,
        right: HashSet<String>,
    ) -> HashSet<String> {
        left.iter()
            .filter(|path| Self::paths_rebind_target(&right, path))
            .chain(
                right
                    .iter()
                    .filter(|path| Self::paths_rebind_target(&left, path)),
            )
            .cloned()
            .collect()
    }

    pub(super) fn record_field_rebound(&mut self, path: &str, definitely_replaces_native: bool) {
        let environment_target = ["_G", "_ENV"].into_iter().find_map(|root| {
            path.strip_prefix(&format!("{root}."))
                .filter(|_| !self.is_shadowed_root(root))
                .map(|target| (root, target.to_owned()))
        });
        let environment_may_be_native = environment_target
            .as_ref()
            .is_some_and(|(root, _)| !self.is_definitely_rebound_target(root));
        let environment_must_be_native = environment_target
            .as_ref()
            .is_some_and(|(root, _)| !self.is_rebound_target(root));
        self.invalidate_cooldown_path(path);
        self.record_player_view_write(path);
        self.invalidate_count_local(path);
        self.guards.distance_locals.remove(path);
        let root = path.split('.').next().unwrap_or(path);
        if self
            .local_scopes
            .iter()
            .any(|scope| scope.contains_key(root))
            || self.parameter_names.contains(root)
        {
            if self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
            {
                if definitely_replaces_native {
                    self.definitely_rebound_paths.insert(path.to_owned());
                } else {
                    self.forget_definite_rebound(path);
                }
            }
            return;
        }
        self.rebound_table_paths.insert(path.to_owned());
        if definitely_replaces_native {
            self.definitely_rebound_paths.insert(path.to_owned());
        } else {
            self.forget_definite_rebound(path);
        }
        if let Some((_, target)) = environment_target {
            if environment_may_be_native {
                self.rebound_table_paths.insert(target.clone());
            }
            if environment_must_be_native && definitely_replaces_native {
                self.definitely_rebound_paths.insert(target);
            } else if !definitely_replaces_native {
                self.forget_definite_rebound(&target);
            }
        }
    }

    pub(super) fn is_definite_non_native_value(expression: &Expression) -> bool {
        match expression {
            Expression::Function(_)
            | Expression::TableConstructor(_)
            | Expression::Number(_)
            | Expression::String(_) => true,
            Expression::Symbol(token) => {
                matches!(token.token().to_string().as_str(), "nil" | "true" | "false")
            }
            Expression::Parentheses { expression, .. } => {
                Self::is_definite_non_native_value(expression)
            }
            _ => false,
        }
    }

    pub(super) fn forget_definite_rebound(&mut self, path: &str) {
        let prefix = format!("{path}.");
        self.definitely_rebound_paths.retain(|known| {
            known != path && !known.starts_with(&prefix) && !path.starts_with(&format!("{known}."))
        });
    }
}
