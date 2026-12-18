//! State bags: `Player(id).state`, `Entity(entity).state` and
//! `GlobalState`, which the server shares with other scripts and, when
//! replicated, with clients. Other code trusts what the server writes there,
//! so client data written to a state bag is reported.

use full_moon::{
    ast::{Call, Expression, FunctionArgs, FunctionCall, Index, Prefix, Suffix, Var},
    node::Node,
};

use crate::analysis::Severity;

use super::FlowVisitor;

/// Whose state bag a write changes.
#[derive(Clone, Copy, PartialEq)]
enum StateBag {
    Player,
    Entity,
    Global,
}

/// A state bag access: whose bag, the expression naming its owner, and the
/// suffixes after `.state` (or after `GlobalState`).
struct StateBagAccess<'e> {
    bag: StateBag,
    owner: Option<&'e Expression>,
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
        if self.is_shadowed_root(&root)
            || self.local_names.contains(&root)
            || self.is_definitely_rebound_target(&root)
        {
            return None;
        }
        match root.as_str() {
            "GlobalState" => Some(StateBagAccess {
                bag: StateBag::Global,
                owner: None,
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
                    owner: Some(arguments.iter().next()?),
                    rest: rest.to_vec(),
                })
            }
            _ => None,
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
        let value = arguments.iter().nth(1);
        self.report_state_bag_write(call, access.bag, access.owner, value);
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
        if !matches!(access.rest.as_slice(), [Suffix::Index(_)]) {
            return;
        }
        self.report_state_bag_write(variable, access.bag, access.owner, value);
    }

    fn report_state_bag_write(
        &mut self,
        node: &impl Node,
        bag: StateBag,
        owner: Option<&Expression>,
        value: Option<&Expression>,
    ) {
        let bag_name = match bag {
            StateBag::Player => "a player's state bag",
            StateBag::Entity => "an entity's state bag",
            StateBag::Global => "`GlobalState`",
        };
        if value.is_some_and(|value| self.fact(value).is_client_controlled()) {
            self.report_asset(
                node,
                Severity::Medium,
                "client-value-to-sink",
                &format!(
                    "Client-controlled value is written to {bag_name}, which other scripts trust as server state."
                ),
            );
        }
        let Some(owner) = owner else {
            return;
        };
        let owned = matches!(
            owner,
            Expression::Var(Var::Name(name))
                if self.guards.owned_entities.contains(&name.token().to_string())
        );
        if self.fact(owner).is_client_controlled() && !owned {
            let (category, detail) = match bag {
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
