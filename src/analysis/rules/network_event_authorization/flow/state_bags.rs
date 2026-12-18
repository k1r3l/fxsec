//! State bags: `Player(id).state`, `Entity(entity).state` and
//! `GlobalState`, which the server shares with other scripts and, when
//! replicated, with clients. Other code trusts what the server writes there,
//! so client data written to a state bag is reported.

use full_moon::{
    ast::{Call, Expression, FunctionArgs, FunctionCall, Index, Prefix, Suffix, Var},
    node::Node,
};

use crate::analysis::{Severity, lua::constant_string};

use super::{FlowVisitor, syntax::without_parentheses};

/// Whose state bag a write changes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum StateBag {
    Player,
    Entity,
    Global,
}

/// A local bound to a state bag, as `state` after `local state =
/// Player(src).state`: whose bag, and whether the client chose its owner.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct StateBagLocal {
    pub(super) bag: StateBag,
    pub(super) client_owner: bool,
}

/// A state bag access: whose bag, whether the client chose its owner, and
/// the suffixes after `.state` (or after `GlobalState`, or the local).
struct StateBagAccess<'e> {
    bag: StateBag,
    client_owner: bool,
    rest: Vec<&'e Suffix>,
}

impl FlowVisitor<'_> {
    fn state_bag_access<'e>(
        &self,
        prefix: &'e Prefix,
        suffixes: Vec<&'e Suffix>,
    ) -> Option<StateBagAccess<'e>> {
        let Prefix::Name(name) = prefix else {
            return None;
        };
        let root = name.token().to_string();
        if let Some(local) = self.guards.state_bag_locals.get(&root) {
            return Some(StateBagAccess {
                bag: local.bag,
                client_owner: local.client_owner,
                rest: suffixes,
            });
        }
        if self.is_shadowed_root(&root)
            || self.local_names.contains(&root)
            || self.is_definitely_rebound_target(&root)
        {
            return None;
        }
        match root.as_str() {
            "GlobalState" => Some(StateBagAccess {
                bag: StateBag::Global,
                client_owner: false,
                rest: suffixes,
            }),
            "Player" | "Entity" => {
                let [
                    Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
                        arguments, ..
                    })),
                    Suffix::Index(Index::Dot { name: state, .. }),
                    rest @ ..,
                ] = suffixes.as_slice()
                else {
                    return None;
                };
                if state.token().to_string() != "state" {
                    return None;
                }
                Some(StateBagAccess {
                    bag: if root == "Player" {
                        StateBag::Player
                    } else {
                        StateBag::Entity
                    },
                    client_owner: self.is_client_owner(arguments.iter().next()?),
                    rest: rest.to_vec(),
                })
            }
            _ => None,
        }
    }

    /// Whether the client chose the owner of a state bag: a client value,
    /// other than an entity the client was checked to own or stand by.
    fn is_client_owner(&self, owner: &Expression) -> bool {
        let checked = matches!(
            owner,
            Expression::Var(Var::Name(name))
                if self.guards.owned_entities.contains(&name.token().to_string())
        );
        self.fact(owner).is_client_controlled() && !checked
    }

    /// Records `local state = Player(src).state`, or `GlobalState`, so
    /// writes through the local are writes to the state bag.
    pub(super) fn record_state_bag_local(&mut self, name: &str, value: &Expression) {
        let local_of = |access: Option<StateBagAccess>| {
            access
                .filter(|access| access.rest.is_empty())
                .map(|access| StateBagLocal {
                    bag: access.bag,
                    client_owner: access.client_owner,
                })
        };
        let local = match without_parentheses(value) {
            Expression::Var(Var::Name(root)) => {
                local_of(self.state_bag_access(&Prefix::Name(root.clone()), Vec::new()))
            }
            Expression::Var(Var::Expression(variable)) => {
                local_of(self.state_bag_access(variable.prefix(), variable.suffixes().collect()))
            }
            _ => None,
        };
        match local {
            Some(local) => {
                self.guards.state_bag_locals.insert(name.to_owned(), local);
            }
            None => {
                self.guards.state_bag_locals.remove(name);
            }
        }
    }

    /// Reports `bag:set(key, value, replicated)` with client data. Returns
    /// whether `call` was a state bag write.
    pub(super) fn inspect_state_bag_call(&mut self, call: &FunctionCall) -> bool {
        let Some(access) = self.state_bag_access(call.prefix(), call.suffixes().collect()) else {
            return false;
        };
        let [Suffix::Call(Call::MethodCall(method))] = access.rest.as_slice() else {
            return false;
        };
        if method.name().token().to_string() != "set" {
            return false;
        }
        let FunctionArgs::Parentheses { arguments, .. } = method.args() else {
            return true;
        };
        let key = arguments.iter().next().map(StateKey::Expression);
        let value = arguments.iter().nth(1);
        self.report_state_bag_write(call, &access, key, value);
        true
    }

    /// Reports `bag.key = value` or `bag[key] = value` with client data.
    pub(super) fn inspect_state_bag_assignment(
        &mut self,
        variable: &Var,
        value: Option<&Expression>,
    ) {
        let Var::Expression(variable) = variable else {
            return;
        };
        let Some(access) = self.state_bag_access(variable.prefix(), variable.suffixes().collect())
        else {
            return;
        };
        let key = match access.rest.as_slice() {
            [Suffix::Index(Index::Dot { name, .. })] => StateKey::Name(name.token().to_string()),
            [Suffix::Index(Index::Brackets { expression, .. })] => StateKey::Expression(expression),
            _ => return,
        };
        self.report_state_bag_write(variable, &access, Some(key), value);
    }

    /// Whether a write to state bag key `key` is sensitive: the client
    /// chooses the key, so it may write any key, or a policy declares that
    /// other scripts trust the key as server state.
    fn is_sensitive_state_write(&self, key: Option<StateKey>) -> bool {
        match key {
            Some(StateKey::Name(name)) => self.policy.is_sensitive_state_key(&name),
            Some(StateKey::Expression(expression)) => {
                self.fact(expression).is_client_influenced()
                    || constant_string(expression)
                        .is_some_and(|key| self.policy.is_sensitive_state_key(&key))
            }
            None => false,
        }
    }

    fn report_state_bag_write(
        &mut self,
        node: &impl Node,
        access: &StateBagAccess,
        key: Option<StateKey>,
        value: Option<&Expression>,
    ) {
        let bag_name = match access.bag {
            StateBag::Player => "a player's state bag",
            StateBag::Entity => "an entity's state bag",
            StateBag::Global => "`GlobalState`",
        };
        if value.is_some_and(|value| self.fact(value).is_client_controlled()) {
            let (severity, detail) = if self.is_sensitive_state_write(key) {
                (
                    Severity::High,
                    format!(
                        "Client-controlled value is written to {bag_name} under a key the client chooses or that other scripts trust as server state."
                    ),
                )
            } else {
                (
                    Severity::Medium,
                    format!(
                        "Client-controlled value is written to {bag_name}, which other scripts trust as server state."
                    ),
                )
            };
            self.report_asset(node, severity, "client-value-to-sink", &detail);
        }
        if access.client_owner {
            let (category, detail) = match access.bag {
                StateBag::Player => (
                    "client-identity",
                    "A client-chosen player's state bag is written.",
                ),
                _ => (
                    "client-entity",
                    "A client-chosen entity's state bag is written without a check that the client owns it.",
                ),
            };
            self.report_asset(node, Severity::Medium, category, detail);
        }
    }
}

/// The key of a state bag write: a field name, or the expression of a
/// `set` key or a bracket index.
#[derive(Clone)]
enum StateKey<'e> {
    Name(String),
    Expression(&'e Expression),
}
