//! Payments that entitle the triggering client to a grant: catalog purchases,
//! checked payments and sales, and fixed exchanges.

use full_moon::ast::{Expression, Prefix, Suffix, Var};

use crate::policy::SinkKind;

use super::{
    FlowVisitor, ValueFact,
    sinks::is_single_item,
    state::SourcePlayer,
    syntax::{
        call_or_method_arguments, call_or_method_target, condition_proves, direct_checked_call,
        static_number,
    },
};

/// What a checked money removal from the paying client pays for.
pub(super) enum Payment {
    /// A fixed positive price, which pays for one server-fixed grant.
    FixedPrice,
    /// The price of the validated catalog item with this name.
    CatalogItem(String),
}

impl FlowVisitor<'_> {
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

    pub(super) fn invalidate_purchase_name(&mut self, name: &str) {
        if self.guards.source_player_name() == Some(name) {
            self.guards.source_player = None;
        }
        if self
            .guards
            .payment
            .catalog_price
            .as_ref()
            .is_some_and(|(price, item)| price == name || item == name)
        {
            self.guards.payment.catalog_price = None;
            self.guards.payment.validated_price = None;
        }
        if self
            .guards
            .payment
            .validated_price
            .as_ref()
            .is_some_and(|(price, item)| price == name || item == name)
        {
            self.guards.payment.validated_price = None;
        }
        if self.guards.payment.paid_item.as_deref() == Some(name) {
            self.guards.payment.paid_item = None;
        }
        if self.guards.payment.sold_price.as_deref() == Some(name) {
            self.guards.payment.sold_price = None;
        }
    }

    pub(super) fn record_purchase_binding(&mut self, name: &str, expression: &Expression) {
        if let Expression::FunctionCall(call) = expression
            && let Some(lookup) = call_or_method_target(call)
                .map(|target| self.canonical_target(target))
                .filter(|target| self.policy.is_player_lookup(target))
            && self.call_result_fact(call) == ValueFact::ServerPlayer
            && call_or_method_arguments(call)
                .first()
                .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource)
        {
            self.guards.source_player = Some(SourcePlayer {
                name: name.to_owned(),
                lookup,
            });
        }
        if let Some(item) = self.catalog_item_lookup(expression) {
            self.guards.payment.catalog_price = Some((name.to_owned(), item));
        }
    }

    pub(super) fn catalog_item_lookup(&self, expression: &Expression) -> Option<String> {
        let Expression::Var(Var::Expression(variable)) = expression else {
            return None;
        };
        let Prefix::Name(root) = variable.prefix() else {
            return None;
        };
        let root = root.token().to_string();
        if !self.is_server_config_root(&root)
            || !matches!(
                self.fact(expression),
                ValueFact::ServerDerived | ValueFact::ServerConfigured
            )
        {
            return None;
        }
        // `<config root>.<table>[item]`, with one or more static fields naming
        // a server configuration table that the handler has not rebound.
        let suffixes = variable.suffixes().collect::<Vec<_>>();
        let (
            Some(Suffix::Index(full_moon::ast::Index::Brackets {
                expression: item, ..
            })),
            fields,
        ) = (
            suffixes.last(),
            &suffixes[..suffixes.len().saturating_sub(1)],
        )
        else {
            return None;
        };
        let mut table = root;
        for field in fields {
            let Suffix::Index(full_moon::ast::Index::Dot { name, .. }) = field else {
                return None;
            };
            table.push('.');
            table.push_str(&name.token().to_string());
            if self
                .facts
                .get(&table)
                .is_some_and(|fact| *fact != ValueFact::ServerDerived)
            {
                return None;
            }
        }
        if fields.is_empty() {
            return None;
        }
        let Expression::Var(Var::Name(item)) = item else {
            return None;
        };
        let item = item.token().to_string();
        (self.facts.get(&item) == Some(&ValueFact::ClientControlled)).then_some(item)
    }
}
