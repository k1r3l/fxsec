//! Guards that conditions prove: authorization (job, group, ACE or a
//! framework permission), distance to a server position, and checks that
//! depend on client data.

use full_moon::ast::{BinOp, Expression, Index, Suffix, UnOp, Var};

use super::{
    FlowVisitor, ValueFact,
    state::EntityLocal,
    syntax::{
        call_or_method_arguments, call_or_method_target, comparison_proves_not_greater,
        condition_proves, static_field_path, static_number, variable_root_name,
        without_parentheses,
    },
};

impl FlowVisitor<'_> {
    pub(super) fn record_condition_guard(&mut self, condition: &Expression, truth: bool) {
        let mut listed = Vec::new();
        if self.client_data_in(condition, Some(&mut listed)) {
            self.guards.client_controlled = true;
        } else {
            for key in listed {
                if !self.guards.listed_keys.contains(&key) {
                    self.guards.listed_keys.push(key);
                }
            }
        }
        self.guards.authorization |= self.condition_is_authorization(condition, !truth);
        self.guards.ace_privilege |= self.condition_is_ace_privilege(condition, !truth);
        self.apply_transaction_guard(condition, truth);
        self.guards.distance |= self.condition_is_distance(condition, !truth);
        // Every entity some ownership check names, then those the condition
        // proves owned when it has `truth`.
        let candidates = std::cell::RefCell::new(Vec::new());
        condition_proves(condition, truth, &|atom, _| {
            if let Some(entity) = self
                .owned_entity_atom(atom, true)
                .or_else(|| self.owned_entity_atom(atom, false))
            {
                candidates.borrow_mut().push(entity);
            }
            false
        });
        let owned = candidates
            .into_inner()
            .into_iter()
            .filter(|entity| {
                condition_proves(condition, truth, &|atom, holds| {
                    self.owned_entity_atom(atom, holds).as_ref() == Some(entity)
                })
            })
            .collect::<Vec<_>>();
        self.guards.owned_entities.extend(owned);
        self.record_entity_checks(condition, truth);
        if let Some(key) = self.helper_armed_cooldown(condition, truth) {
            // The helper checked the cooldown and armed it again.
            self.guards.cooldown_table = Some(key.clone());
            self.guards.cooldown_written_table = Some(key);
        } else if let Some(table) = self.condition_cooldown_table(condition, !truth) {
            self.guards.cooldown_table = Some(table);
        }
        self.record_state_token(condition, truth);
    }

    pub(super) fn condition_uses_client_data(&self, expression: &Expression) -> bool {
        self.client_data_in(expression, None)
    }

    /// Whether `expression` reads client data. With `listed`, a client key
    /// looked up in a server list, as in `Config.Items[item]`, is collected
    /// there instead.
    fn client_data_in(
        &self,
        expression: &Expression,
        mut listed: Option<&mut Vec<String>>,
    ) -> bool {
        if let Some(keys) = listed.as_deref_mut()
            && let Some(key) = self.server_listed_key(expression)
        {
            keys.push(key);
            return false;
        }
        // Operators are read through their operands, so a listed key inside
        // `not Config.Items[item] or flag` is still collected.
        match expression {
            Expression::BinaryOperator { lhs, rhs, .. } => {
                let left = self.client_data_in(lhs, listed.as_deref_mut());
                let right = self.client_data_in(rhs, listed.as_deref_mut());
                return left || right || self.fact(expression).is_client_influenced();
            }
            Expression::Parentheses {
                expression: inner, ..
            }
            | Expression::UnaryOperator {
                expression: inner, ..
            } => {
                return self.client_data_in(inner, listed)
                    || self.fact(expression).is_client_influenced();
            }
            _ => {}
        }
        if self.fact(expression).is_client_influenced() {
            return true;
        }
        match expression {
            Expression::FunctionCall(call) => call_or_method_arguments(call)
                .iter()
                .any(|argument| self.client_data_in(argument, listed.as_deref_mut())),
            Expression::Var(Var::Expression(variable)) => variable.suffixes().any(|suffix| {
                matches!(suffix, Suffix::Index(Index::Brackets { expression, .. })
                    if self.client_data_in(expression, None))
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
                || self.console_atom(atom, truth)
                || self.player_field_equals_literal(atom, truth, self.policy.player_job_fields())
                || self.player_field_equals_literal(atom, truth, self.policy.player_group_fields())
                || self.helper_call_proves(atom, truth, &|helper, returned| {
                    helper.guards.authorization
                        || returned.is_some_and(|returned| {
                            helper.condition_is_authorization(returned, false)
                        })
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
                || self.console_atom(atom, truth)
                || self.player_field_equals_literal(atom, truth, self.policy.player_group_fields())
                || self.helper_call_proves(atom, truth, &|helper, returned| {
                    helper.guards.ace_privilege
                        || returned.is_some_and(|returned| {
                            helper.condition_is_ace_privilege(returned, false)
                        })
                })
        })
    }

    /// The local an atom proves the triggering client owns:
    /// `NetworkGetEntityOwner(entity) == source` holding, or `~=` failing,
    /// either way round.
    fn owned_entity_atom(&self, atom: &Expression, truth: bool) -> Option<String> {
        let Expression::BinaryOperator { lhs, binop, rhs } = without_parentheses(atom) else {
            return None;
        };
        let holds = match binop {
            BinOp::TwoEqual(_) => truth,
            BinOp::TildeEqual(_) => !truth,
            _ => return None,
        };
        let owner_of = |expression: &Expression| {
            let Expression::FunctionCall(call) = without_parentheses(expression) else {
                return None;
            };
            if call_or_method_target(call).as_deref() != Some("NetworkGetEntityOwner")
                || self.is_shadowed_root("NetworkGetEntityOwner")
            {
                return None;
            }
            match call_or_method_arguments(call).as_slice() {
                [Expression::Var(Var::Name(name))] => Some(name.token().to_string()),
                _ => None,
            }
        };
        let entity = match (owner_of(lhs), owner_of(rhs)) {
            (Some(entity), None) if self.fact(rhs) == ValueFact::TrustedSource => entity,
            (None, Some(entity)) if self.fact(lhs) == ValueFact::TrustedSource => entity,
            _ => return None,
        };
        holds.then_some(entity)
    }

    /// `source == 0` holding, or `source ~= 0` failing: the server console
    /// runs the code, not a player. Only a server command can be run from
    /// the console; for a network event the check never holds.
    pub(super) fn console_atom(&self, atom: &Expression, truth: bool) -> bool {
        let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
            return false;
        };
        let holds = match binop {
            BinOp::TwoEqual(_) => truth,
            BinOp::TildeEqual(_) => !truth,
            _ => return false,
        };
        let is_zero = |expression: &Expression| static_number(expression) == Some(0.0);
        holds
            && ((self.fact(lhs) == ValueFact::TrustedSource && is_zero(rhs))
                || (is_zero(lhs) && self.fact(rhs) == ValueFact::TrustedSource))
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
                helper.guards.distance
                    || returned
                        .is_some_and(|returned| helper.condition_is_distance(returned, false))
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
        match without_parentheses(expression) {
            Expression::FunctionCall(call) => return self.is_native_distance_call(call),
            Expression::Var(Var::Name(name)) => {
                return self
                    .guards
                    .distance_locals
                    .contains(&name.token().to_string());
            }
            _ => {}
        }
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

    /// Remembers a local bound to a distance `has_server_distance` accepts.
    pub(super) fn record_distance_local(&mut self, name: &str, expression: &Expression) {
        if self.has_server_distance(expression) {
            self.guards.distance_locals.insert(name.to_owned());
        } else {
            self.guards.distance_locals.remove(name);
        }
    }

    /// `Vdist`, `Vdist2` or `GetDistanceBetweenCoords` between the
    /// components of the triggering player's position, as in
    /// `coords.x, coords.y, coords.z`, and three server values. `Vdist2`
    /// returns the squared distance, which a comparison bounds just as well.
    fn is_native_distance_call(&self, call: &full_moon::ast::FunctionCall) -> bool {
        let Some(target) = call_or_method_target(call) else {
            return false;
        };
        if !matches!(
            target.as_str(),
            "Vdist" | "Vdist2" | "GetDistanceBetweenCoords"
        ) || self.is_shadowed_root(&target)
            || self.is_rebound_target(&target)
        {
            return false;
        }
        let arguments = call_or_method_arguments(call);
        let (Some(first), Some(second)) = (arguments.get(0..3), arguments.get(3..6)) else {
            return false;
        };
        let server_point = |point: &[&Expression]| {
            point.iter().all(|component| {
                matches!(
                    self.fact(component),
                    ValueFact::ServerDerived
                        | ValueFact::ServerConfigured
                        | ValueFact::ServerCoordinates
                )
            })
        };
        let player_first = self.is_player_position_components(first);
        let player_second = self.is_player_position_components(second);
        (player_first && !player_second && server_point(second))
            || (player_second && !player_first && server_point(first))
    }

    /// Whether three arguments are `name.x, name.y, name.z` of one name
    /// bound to the triggering player's position.
    fn is_player_position_components(&self, components: &[&Expression]) -> bool {
        let mut roots = components
            .iter()
            .zip(["x", "y", "z"])
            .map(|(component, axis)| {
                let Expression::Var(Var::Expression(variable)) = without_parentheses(component)
                else {
                    return None;
                };
                let mut suffixes = variable.suffixes();
                let (Some(Suffix::Index(Index::Dot { name, .. })), None) =
                    (suffixes.next(), suffixes.next())
                else {
                    return None;
                };
                let root = variable_root_name(variable)?;
                (name.token().to_string() == axis).then_some(root)
            });
        let Some(Some(root)) = roots.next() else {
            return false;
        };
        roots.all(|other| other.as_deref() == Some(root.as_str()))
            && self.facts.get(&root) == Some(&ValueFact::ServerCoordinates)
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

    /// Narrows client values the condition proves to be keys of a
    /// server-configured table, such as `item` after
    /// `if not Config.AllowedItems[item] then return end`. The client still
    /// picks the value, but only from the keys the server lists, so it is
    /// bounded like a value checked against a static range.
    pub(super) fn mark_server_listed_keys(&mut self, condition: &Expression, truth: bool) {
        let mut keys = Vec::new();
        self.client_data_in(condition, Some(&mut keys));
        keys.retain(|key| {
            condition_proves(condition, truth, &|atom, holds| {
                holds
                    && (self.server_listed_key(atom).as_deref() == Some(key.as_str())
                        || matches!(
                            without_parentheses(atom),
                            Expression::BinaryOperator { lhs, binop: BinOp::TildeEqual(_), rhs }
                                if is_nil(rhs)
                                    && self.server_listed_key(lhs).as_deref() == Some(key.as_str())
                        ))
            })
        });
        for key in keys {
            // A narrowing, not an assignment: the value is the same.
            self.facts.insert(key, ValueFact::Bounded);
        }
    }

    /// The client key of `Config.Items[key]`, a lookup in a
    /// server-configured table through a static field path.
    pub(super) fn server_listed_key(&self, lookup: &Expression) -> Option<String> {
        let Expression::Var(Var::Expression(variable)) = without_parentheses(lookup) else {
            return None;
        };
        let suffixes = variable.suffixes().collect::<Vec<_>>();
        let (Suffix::Index(Index::Brackets { expression, .. }), table) = suffixes.split_last()?
        else {
            return None;
        };
        let key = expression_path(expression)?;
        (table
            .iter()
            .all(|suffix| matches!(suffix, Suffix::Index(Index::Dot { .. })))
            && self.fact(expression).is_client_influenced()
            && self.fact(lookup) == ValueFact::ServerConfigured)
            .then_some(key)
    }

    /// Whether a guard condition read on this path is client data, other
    /// than a client key checked against a server list whose value is
    /// one of `granted`: `if Config.Items[item] then AddItem(src, item)`
    /// validates the item, while `if Config.Jobs[job] then` lets the
    /// client claim a job.
    pub(super) fn client_guard_for(&self, granted: &[Option<&Expression>]) -> bool {
        self.guards.client_controlled
            || self.guards.listed_keys.iter().any(|key| {
                !granted
                    .iter()
                    .flatten()
                    .any(|value| expression_path(value).as_deref() == Some(key.as_str()))
            })
    }
}

fn is_nil(expression: &Expression) -> bool {
    matches!(without_parentheses(expression), Expression::Symbol(token) if token.token().to_string() == "nil")
}

/// The name or static field path an expression reads, such as `data.item`.
fn expression_path(expression: &Expression) -> Option<String> {
    match without_parentheses(expression) {
        Expression::Var(Var::Name(name)) => Some(name.token().to_string()),
        Expression::Var(Var::Expression(variable)) => static_field_path(variable),
        _ => None,
    }
}

impl FlowVisitor<'_> {
    /// Forgets what is known about a name that now holds another value,
    /// including what other locals said about the entity it held.
    pub(super) fn forget_entity_local(&mut self, name: &str) {
        self.guards.owned_entities.remove(name);
        self.guards.kind_checked_entities.remove(name);
        self.guards.entity_locals.remove(name);
        self.guards.entity_locals.retain(|_, local| match local {
            EntityLocal::Coords(entity) | EntityLocal::Distance(entity) => entity != name,
        });
    }

    /// Records `local coords = GetEntityCoords(entity)` and `local distance
    /// = #(coords - playerCoords)` for a client-chosen entity.
    pub(super) fn record_entity_local(&mut self, name: &str, value: &Expression) {
        let local = self
            .entity_coords_of(value)
            .map(EntityLocal::Coords)
            .or_else(|| self.entity_distance_of(value).map(EntityLocal::Distance));
        match local {
            Some(local) => {
                self.guards.entity_locals.insert(name.to_owned(), local);
            }
            None => {
                self.guards.entity_locals.remove(name);
            }
        }
    }

    /// The client-chosen entity local whose position `expression` is:
    /// `GetEntityCoords(entity)`, or a local bound to it.
    fn entity_coords_of(&self, expression: &Expression) -> Option<String> {
        match without_parentheses(expression) {
            Expression::FunctionCall(call) => {
                if call_or_method_target(call).as_deref() != Some("GetEntityCoords")
                    || self.is_shadowed_root("GetEntityCoords")
                    || self.is_rebound_target("GetEntityCoords")
                {
                    return None;
                }
                let [Expression::Var(Var::Name(entity))] = call_or_method_arguments(call)[..]
                else {
                    return None;
                };
                let entity = entity.token().to_string();
                self.facts
                    .get(&entity)
                    .is_some_and(|fact| fact.is_client_controlled())
                    .then_some(entity)
            }
            Expression::Var(Var::Name(name)) => {
                match self.guards.entity_locals.get(&name.token().to_string()) {
                    Some(EntityLocal::Coords(entity)) => Some(entity.clone()),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The client-chosen entity local whose distance from the triggering
    /// player `expression` is: `#(entityCoords - playerCoords)` either way
    /// round, or a local bound to it.
    fn entity_distance_of(&self, expression: &Expression) -> Option<String> {
        match without_parentheses(expression) {
            Expression::Var(Var::Name(name)) => {
                match self.guards.entity_locals.get(&name.token().to_string()) {
                    Some(EntityLocal::Distance(entity)) => Some(entity.clone()),
                    _ => None,
                }
            }
            Expression::UnaryOperator {
                unop: UnOp::Hash(_),
                expression,
            } => {
                let Expression::BinaryOperator {
                    lhs,
                    binop: BinOp::Minus(_),
                    rhs,
                } = without_parentheses(expression)
                else {
                    return None;
                };
                match (self.entity_coords_of(lhs), self.entity_coords_of(rhs)) {
                    (Some(entity), None) if self.is_server_coordinate_value(rhs) => Some(entity),
                    (None, Some(entity)) if self.is_server_coordinate_value(lhs) => Some(entity),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Notes the entities a condition with `truth` proves the triggering
    /// player stands by, and those whose type or model it limits.
    fn record_entity_checks(&mut self, condition: &Expression, truth: bool) {
        let proven = |find: &dyn Fn(&Expression, bool) -> Option<String>| {
            let candidates = std::cell::RefCell::new(Vec::new());
            condition_proves(condition, truth, &|atom, _| {
                for holds in [true, false] {
                    if let Some(entity) = find(atom, holds) {
                        candidates.borrow_mut().push(entity);
                    }
                }
                false
            });
            candidates
                .into_inner()
                .into_iter()
                .filter(|entity| {
                    condition_proves(condition, truth, &|atom, holds| {
                        find(atom, holds).as_ref() == Some(entity)
                    })
                })
                .collect::<Vec<_>>()
        };
        let near = proven(&|atom, holds| self.entity_near_atom(atom, holds));
        let kind = proven(&|atom, holds| self.entity_kind_atom(atom, holds));
        self.guards.owned_entities.extend(near);
        self.guards.kind_checked_entities.extend(kind);
    }

    /// The entity an atom with this truth proves the triggering player is
    /// within a server-chosen distance of, as `#(GetEntityCoords(entity) -
    /// GetEntityCoords(GetPlayerPed(source))) <= 5.0`.
    fn entity_near_atom(&self, atom: &Expression, truth: bool) -> Option<String> {
        let Expression::BinaryOperator { lhs, binop, rhs } = without_parentheses(atom) else {
            return None;
        };
        let (entity, limit, distance_on_left) =
            match (self.entity_distance_of(lhs), self.entity_distance_of(rhs)) {
                (Some(entity), None) => (entity, rhs, true),
                (None, Some(entity)) => (entity, lhs, false),
                _ => return None,
            };
        (!self.condition_uses_client_data(limit)
            && comparison_proves_not_greater(binop, truth, distance_on_left))
        .then_some(entity)
    }

    /// The entity whose kind an atom with this truth limits to the server's
    /// choice: `GetEntityType(entity) == 2`, `GetEntityModel(entity) ==
    /// model` with a server model, or a server list indexed by the model, as
    /// `Config.models[GetEntityModel(entity)]`.
    fn entity_kind_atom(&self, atom: &Expression, truth: bool) -> Option<String> {
        let entity_of = |expression: &Expression, natives: &[&str]| {
            let Expression::FunctionCall(call) = without_parentheses(expression) else {
                return None;
            };
            let target = call_or_method_target(call)?;
            if !natives.contains(&target.as_str())
                || self.is_shadowed_root(&target)
                || self.is_rebound_target(&target)
            {
                return None;
            }
            let [Expression::Var(Var::Name(entity))] = call_or_method_arguments(call)[..] else {
                return None;
            };
            let entity = entity.token().to_string();
            self.facts
                .get(&entity)
                .is_some_and(|fact| fact.is_client_controlled())
                .then_some(entity)
        };
        match without_parentheses(atom) {
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let holds = match binop {
                    BinOp::TwoEqual(_) => truth,
                    BinOp::TildeEqual(_) => !truth,
                    _ => return None,
                };
                let natives = ["GetEntityType", "GetEntityModel"];
                let (entity, other) = match (entity_of(lhs, &natives), entity_of(rhs, &natives)) {
                    (Some(entity), None) => (entity, rhs),
                    (None, Some(entity)) => (entity, lhs),
                    _ => return None,
                };
                (holds && !self.condition_uses_client_data(other)).then_some(entity)
            }
            Expression::Var(Var::Expression(variable)) if truth => {
                let suffixes = variable.suffixes().collect::<Vec<_>>();
                let (Suffix::Index(Index::Brackets { expression, .. }), table) =
                    suffixes.split_last()?
                else {
                    return None;
                };
                let entity = entity_of(expression, &["GetEntityModel"])?;
                (table
                    .iter()
                    .all(|suffix| matches!(suffix, Suffix::Index(Index::Dot { .. })))
                    && variable_root_name(variable)
                        .is_some_and(|root| self.is_server_config_root(&root)))
                .then_some(entity)
            }
            _ => None,
        }
    }
}
