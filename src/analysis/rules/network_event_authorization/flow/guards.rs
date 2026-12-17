use full_moon::ast::{BinOp, Expression, FunctionCall, Suffix, UnOp, Var};

use crate::policy::SinkKind;

use super::{
    FlowVisitor, ValueFact,
    sinks::is_single_item,
    state::PlayerView,
    syntax::{
        boolean_literal, bound_rejection, call_or_method_arguments, call_or_method_target,
        collect_or_terms, comparison_proves_not_greater, condition_proves, direct_checked_call,
        is_type_rejection, policy_call_target, static_accessor_path, static_number,
        variable_root_name, without_parentheses,
    },
};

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

/// What a checked money removal from the paying client pays for.
pub(super) enum Payment {
    /// A fixed positive price, which pays for one server-fixed grant.
    FixedPrice,
    /// The price of the validated catalog item with this name.
    CatalogItem(String),
}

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

    pub(super) fn apply_transaction_guard(&mut self, condition: &Expression, desired_truth: bool) {
        if let Some((price, item)) = &self.guards.payment.catalog_price
            && condition_proves(condition, desired_truth, &|atom, truth| {
                truth
                    && matches!(atom, Expression::Var(Var::Name(name)) if name.token().to_string() == *price)
            })
        {
            self.guards.payment.validated_price = Some((price.clone(), item.clone()));
        }
        if let Some(payment) = direct_checked_call(condition)
            && condition_proves(condition, desired_truth, &|atom, truth| {
                truth && self.verified_payment(atom).is_some()
            })
            && let Some(payment) = self.verified_payment(payment)
        {
            match payment {
                Payment::CatalogItem(item) => self.guards.payment.paid_item = Some(item),
                Payment::FixedPrice => self.guards.payment.paid_fixed_item = true,
            }
        }
        if let Some(removal) = direct_checked_call(condition)
            && condition_proves(condition, desired_truth, &|atom, truth| {
                truth && self.verified_fixed_exchange(atom)
            })
            && self.verified_fixed_exchange(removal)
        {
            self.guards.payment.paid_fixed_item = true;
        }
        if let Some(removal) = direct_checked_call(condition)
            && condition_proves(condition, desired_truth, &|atom, truth| {
                truth && self.verified_sale_removal(atom).is_some()
            })
            && let Some(price) = self.verified_sale_removal(removal)
        {
            self.guards.payment.sold_price = Some(price);
        }
        self.record_count_checks(condition, desired_truth);
    }

    /// A checked money removal from the paying client, and what it pays for.
    pub(super) fn verified_payment(&self, expression: &Expression) -> Option<Payment> {
        let Expression::FunctionCall(call) = expression else {
            return None;
        };
        let payment = self.resolve_sink(call)?;
        if payment.kind != SinkKind::MoneyRemove
            || !self.recipient_is_source(&payment.recipient)
            || payment
                .account
                .is_some_and(|account| !matches!(account, Expression::String(_)))
        {
            return None;
        }
        let price = payment.amount?;
        if static_number(price).is_some_and(|amount| amount.is_finite() && amount > 0.0) {
            return Some(Payment::FixedPrice);
        }
        let (validated_price, item) = self.guards.payment.validated_price.as_ref()?;
        matches!(price, Expression::Var(Var::Name(name)) if name.token().to_string() == *validated_price)
            .then(|| Payment::CatalogItem(item.clone()))
    }

    /// A checked removal of a server-fixed, positive amount of a
    /// server-fixed item from the triggering client, through a contract
    /// marked `verifies_sale_removal`, such as the ingredients of a recipe.
    /// Like a fixed money payment, it pays for one fixed grant.
    pub(super) fn verified_fixed_exchange(&self, expression: &Expression) -> bool {
        let Expression::FunctionCall(call) = expression else {
            return false;
        };
        let Some(removal) = self.resolve_sink(call) else {
            return false;
        };
        removal.kind == SinkKind::InventoryRemove
            && removal.verifies_sale_removal
            && self.recipient_is_source(&removal.recipient)
            && removal.item.is_some_and(|item| {
                matches!(item, Expression::String(_))
                    || self.fact(item) == ValueFact::ServerConfigured
            })
            && removal.amount.is_some_and(|amount| {
                static_number(amount).is_some_and(|value| value.is_finite() && value > 0.0)
                    || self.fact(amount) == ValueFact::ServerConfigured
            })
    }

    /// A checked removal of one unit of the validated catalog item from the
    /// selling client, through a contract marked `verifies_sale_removal`.
    pub(super) fn verified_sale_removal(&self, expression: &Expression) -> Option<String> {
        let Expression::FunctionCall(call) = expression else {
            return None;
        };
        let removal = self.resolve_sink(call)?;
        if removal.kind != SinkKind::InventoryRemove || !removal.verifies_sale_removal {
            return None;
        }
        let (price, item) = self.guards.payment.validated_price.as_ref()?;
        if !self.recipient_is_source(&removal.recipient)
            || !removal.item.is_some_and(|value| {
                matches!(value, Expression::Var(Var::Name(name)) if name.token().to_string() == *item)
            })
            || !removal.amount.is_some_and(is_single_item)
        {
            return None;
        }
        Some(price.clone())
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
        })
    }

    /// Resolves a static accessor path to a server-side player and the path
    /// below it, through names bound to part of a player object:
    /// `job.name` after `local job = xPlayer.getJob()` resolves to
    /// `xPlayer` and `getJob().name`.
    fn resolve_player_path(&self, path: &str) -> Option<(String, String)> {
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
    fn player_field_equals_literal(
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

    pub(super) fn condition_is_ace_privilege(
        &self,
        condition: &Expression,
        after_return: bool,
    ) -> bool {
        condition_proves(condition, !after_return, &|atom, truth| {
            self.trusted_ace_atom(atom, truth)
                || self.player_field_equals_literal(atom, truth, self.policy.player_group_fields())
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

    pub(super) fn condition_cooldown_table(
        &self,
        condition: &Expression,
        after_return: bool,
    ) -> Option<String> {
        if let Some(table) = self.source_indexed_table(condition)
            && condition_proves(condition, !after_return, &|atom, truth| {
                let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
                    return false;
                };
                let left = self.source_indexed_table(lhs).as_deref() == Some(table.as_str());
                let right = self.source_indexed_table(rhs).as_deref() == Some(table.as_str());
                let left_timer = self.is_timer_value(lhs);
                let right_timer = self.is_timer_value(rhs);
                ((left && right_timer && !right && !left_timer)
                    || (right && left_timer && !left && !right_timer))
                    && comparison_proves_not_greater(binop, truth, left)
            })
        {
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
