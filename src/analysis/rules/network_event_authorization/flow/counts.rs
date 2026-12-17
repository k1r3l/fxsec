//! Item count checks, such as `exports.ox_inventory:Search(source, 'count',
//! 'iron') >= 2`, that prove an unchecked removal of the counted item
//! succeeds, so the removal can pay for a fixed grant.

use full_moon::ast::{
    BinOp, Call, Expression, Field, FunctionArgs, Index, Prefix, Suffix, UnOp, Var,
};

use crate::analysis::lua::constant_string;

use super::{
    FlowVisitor, ValueFact,
    sinks::SinkCall,
    state::CountLocal,
    syntax::{condition_proves, static_field_path, static_number, without_parentheses},
};

/// A call of a possible inventory contract, with the field read from its
/// result, as in `xPlayer.getInventoryItem('iron').count`.
struct InventoryCall<'e> {
    target: String,
    arguments: Vec<&'e Expression>,
    field: Option<String>,
}

impl FlowVisitor<'_> {
    /// A key that identifies a server-fixed item: a string literal or a
    /// static path below a server configuration root.
    pub(super) fn fixed_item_key(&self, item: &Expression) -> Option<String> {
        if let Some(name) = constant_string(item) {
            return Some(format!("'{name}"));
        }
        match without_parentheses(item) {
            Expression::Var(Var::Expression(variable))
                if self.fact(item) == ValueFact::ServerConfigured =>
            {
                static_field_path(variable)
            }
            _ => None,
        }
    }

    /// The name bound to an inventory read that an expression reads, as in
    /// `count` or `counts.iron`.
    fn count_local(&self, expression: &Expression) -> Option<&CountLocal> {
        self.guards
            .payment
            .count_locals
            .get(&local_read_path(expression)?)
    }

    /// Whether a configured function contract applies to a call whose
    /// recipient argument is the triggering client.
    fn source_contract_applies(&self, call: &InventoryCall, recipient: Option<usize>) -> bool {
        !self.is_shadowed_root(&call.target)
            && !self.is_rebound_target(&call.target)
            && recipient.is_some_and(|index| {
                call.arguments
                    .get(index)
                    .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource)
            })
    }

    /// Whether a configured method contract applies to the triggering
    /// client's player object.
    fn player_contract_applies(&self, receiver: &str) -> bool {
        self.is_player_receiver(receiver) && self.guards.source_player_name() == Some(receiver)
    }

    /// The player lookup that returned the triggering client's player
    /// object, which selects the method contracts scoped to it.
    fn source_player_lookup(&self) -> Option<&str> {
        self.guards
            .source_player
            .as_ref()
            .map(|player| player.lookup.as_str())
    }

    /// The item key of an expression that reads how many units of a
    /// server-fixed item the triggering client holds, through a configured
    /// count contract or a name bound to such a read.
    pub(super) fn count_read(&self, expression: &Expression) -> Option<String> {
        let expression = without_parentheses(expression);
        if let Some(local) = self.count_local(expression) {
            return match local {
                CountLocal::Count(item) => Some(item.clone()),
                CountLocal::Holds(..) => None,
            };
        }
        let call = inventory_call(expression)?;
        let target = self.canonical_target(call.target.clone());
        let spec = if let Some(spec) = self.policy.inventory_count(&target) {
            if !self.source_contract_applies(&call, spec.arguments.recipient()) {
                return None;
            }
            spec
        } else {
            let (receiver, spec) = self.policy.inventory_count_method(&target)?;
            if !self.player_contract_applies(receiver) {
                return None;
            }
            spec
        };
        if spec.selector.as_ref().is_some_and(|selector| {
            call.arguments
                .get(selector.index())
                .and_then(|argument| constant_string(argument))
                .as_deref()
                != Some(selector.value.as_str())
        }) {
            return None;
        }
        let item = call.arguments.get(spec.arguments.item())?;
        match (&spec.field, &call.field) {
            (None, None) => self.fixed_item_key(item),
            (Some(declared), Some(read)) if declared == read => self.fixed_item_key(item),
            (None, Some(read)) if spec.item_lists => listed_items(item)?
                .contains(read)
                .then(|| format!("'{read}")),
            _ => None,
        }
    }

    /// The listed item names of a count read through a contract with
    /// `item_lists`, whose result maps each name to its count, as in
    /// `Search(source, 'count', { 'iron', 'wood' })`.
    fn count_table_read(&self, expression: &Expression) -> Option<Vec<String>> {
        let call = inventory_call(without_parentheses(expression))?;
        if call.field.is_some() {
            return None;
        }
        let target = self.canonical_target(call.target.clone());
        let spec = self.policy.inventory_count(&target)?;
        if !spec.item_lists
            || !self.source_contract_applies(&call, spec.arguments.recipient())
            || spec.selector.as_ref().is_some_and(|selector| {
                call.arguments
                    .get(selector.index())
                    .and_then(|argument| constant_string(argument))
                    .as_deref()
                    != Some(selector.value.as_str())
            })
        {
            return None;
        }
        listed_items(call.arguments.get(spec.arguments.item())?)
    }

    /// The item keys and proven least counts of an expression that is true
    /// only when the triggering client holds server-fixed items, through a
    /// configured check contract or a name bound to such a check.
    fn check_read(&self, expression: &Expression) -> Option<Vec<(String, f64)>> {
        let expression = without_parentheses(expression);
        if let Some(local) = self.count_local(expression) {
            return match local {
                CountLocal::Holds(items) => Some(items.clone()),
                CountLocal::Count(_) => None,
            };
        }
        let call = inventory_call(expression)?;
        if call.field.is_some() {
            return None;
        }
        let target = self.canonical_target(call.target.clone());
        let spec = if let Some(spec) = self.policy.inventory_check(&target) {
            if !self.source_contract_applies(&call, spec.arguments.recipient()) {
                return None;
            }
            spec
        } else {
            let (receiver, spec) = self
                .policy
                .inventory_check_method(&target, self.source_player_lookup())?;
            if !self.player_contract_applies(receiver) {
                return None;
            }
            spec
        };
        // An absent amount requires one unit; a present one must be a
        // static positive number, since some checks accept any inventory
        // for a zero or negative amount.
        let amount = match spec
            .arguments
            .amount()
            .and_then(|index| call.arguments.get(index))
        {
            None => None,
            Some(amount) => Some(positive_count(amount)?),
        };
        let item = call.arguments.get(spec.arguments.item())?;
        if let Some(item) = self.fixed_item_key(item) {
            return Some(vec![(item, amount.unwrap_or(1.0))]);
        }
        if spec.item_lists {
            return self.checked_item_table(item, amount);
        }
        None
    }

    /// The item keys and required counts of a table of items that a check
    /// with `item_lists` verifies name by name: a list of fixed items, each
    /// needing `amount` units or one, or a map from item name to a static
    /// count, which a present `amount` replaces. A table with no items, a
    /// repeated item, or any other field proves nothing.
    fn checked_item_table(
        &self,
        table: &Expression,
        amount: Option<f64>,
    ) -> Option<Vec<(String, f64)>> {
        let Expression::TableConstructor(table) = without_parentheses(table) else {
            return None;
        };
        let mut items: Vec<(String, f64)> = Vec::new();
        for field in table.fields() {
            let (item, bound) = match field {
                Field::NoKey(value) => (self.fixed_item_key(value)?, amount.unwrap_or(1.0)),
                Field::NameKey { key, value, .. } => (
                    format!("'{}", key.token()),
                    amount.or_else(|| positive_count(value))?,
                ),
                Field::ExpressionKey { key, value, .. } => (
                    format!("'{}", constant_string(key)?),
                    amount.or_else(|| positive_count(value))?,
                ),
                _ => return None,
            };
            if items.iter().any(|(known, _)| known == &item) {
                return None;
            }
            items.push((item, bound));
        }
        // A mixed table is neither a list nor a map.
        let keyed = table
            .fields()
            .iter()
            .filter(|field| !matches!(field, Field::NoKey(_)))
            .count();
        (!items.is_empty() && (keyed == 0 || keyed == items.len())).then_some(items)
    }

    /// The least count of an item that an atom comparing a count read with
    /// a number proves when it evaluates to `truth`.
    fn count_lower_bound(&self, atom: &Expression, truth: bool) -> Option<(String, f64)> {
        let Expression::BinaryOperator { lhs, binop, rhs } = without_parentheses(atom) else {
            return None;
        };
        let (item, limit, count_on_left) = match (self.count_read(lhs), self.count_read(rhs)) {
            (Some(item), None) => (item, static_number(rhs)?, true),
            (None, Some(item)) => (item, static_number(lhs)?, false),
            _ => return None,
        };
        if !limit.is_finite() {
            return None;
        }
        // Rewrite `limit op count` as `count op' limit`.
        enum Relation {
            AtLeast,
            Above,
            Below,
            AtMost,
            Equal,
            NotEqual,
        }
        let relation = match (binop, count_on_left) {
            (BinOp::GreaterThanEqual(_), true) | (BinOp::LessThanEqual(_), false) => {
                Relation::AtLeast
            }
            (BinOp::GreaterThan(_), true) | (BinOp::LessThan(_), false) => Relation::Above,
            (BinOp::LessThan(_), true) | (BinOp::GreaterThan(_), false) => Relation::Below,
            (BinOp::LessThanEqual(_), true) | (BinOp::GreaterThanEqual(_), false) => {
                Relation::AtMost
            }
            (BinOp::TwoEqual(_), _) => Relation::Equal,
            (BinOp::TildeEqual(_), _) => Relation::NotEqual,
            _ => return None,
        };
        let bound = match (relation, truth) {
            (Relation::AtLeast, true) | (Relation::Below, false) => limit.ceil(),
            (Relation::Above, true) | (Relation::AtMost, false) => limit.floor() + 1.0,
            (Relation::Equal, true) | (Relation::NotEqual, false) => limit,
            _ => return None,
        };
        (bound >= 1.0).then_some((item, bound))
    }

    /// The least counts of items that an atom proves when it evaluates to
    /// `truth`: a count comparison, or a true item check.
    fn atom_lower_bounds(&self, atom: &Expression, truth: bool) -> Vec<(String, f64)> {
        if let Some(bound) = self.count_lower_bound(atom, truth) {
            return vec![bound];
        }
        if truth {
            return self.check_read(atom).unwrap_or_default();
        }
        Vec::new()
    }

    /// Records the item counts that `condition` proves on the path where it
    /// evaluates to `desired_truth`.
    pub(super) fn record_count_checks(&mut self, condition: &Expression, desired_truth: bool) {
        let mut atoms = Vec::new();
        collect_atoms(condition, &mut atoms);
        for atom in atoms {
            for truth in [true, false] {
                let bounds = self.atom_lower_bounds(atom, truth);
                if bounds.is_empty()
                    || !condition_proves(condition, desired_truth, &|candidate, candidate_truth| {
                        std::ptr::eq(candidate, atom) && candidate_truth == truth
                    })
                {
                    continue;
                }
                for (item, bound) in bounds {
                    let known = self.guards.payment.counted_items.entry(item).or_insert(0.0);
                    *known = known.max(bound);
                }
            }
        }
    }

    /// Records that `name` holds a count read, an item check, or a table of
    /// counts, so `name >= 2`, `name`, or `name.iron >= 2` is a count check.
    pub(super) fn record_count_local(&mut self, name: &str, expression: &Expression) {
        if let Some(item) = self.count_read(expression) {
            self.guards
                .payment
                .count_locals
                .insert(name.to_owned(), CountLocal::Count(item));
        } else if let Some(items) = self.check_read(expression) {
            self.guards
                .payment
                .count_locals
                .insert(name.to_owned(), CountLocal::Holds(items));
        } else if let Some(items) = self.count_table_read(expression) {
            for item in items {
                self.guards.payment.count_locals.insert(
                    format!("{name}.{item}"),
                    CountLocal::Count(format!("'{item}")),
                );
            }
        }
    }

    /// Forgets inventory reads bound to `path` or below it, after it is
    /// rebound or written.
    pub(super) fn invalidate_count_local(&mut self, path: &str) {
        let prefix = format!("{path}.");
        self.guards
            .payment
            .count_locals
            .retain(|name, _| name != path && !name.starts_with(&prefix));
    }

    /// A removal from the triggering client consumes the proven count of
    /// its item, and makes reads of that item bound to names stale. A
    /// removal of at most the proven count cannot fail, so it pays for one
    /// fixed grant, like a checked removal. A removal of an item that is not
    /// fixed may consume any counted item.
    pub(super) fn observe_counted_removal(&mut self, sink: &SinkCall) {
        let Some(item) = sink.item.and_then(|item| self.fixed_item_key(item)) else {
            self.guards.payment.counted_items.clear();
            self.guards.payment.count_locals.clear();
            return;
        };
        self.guards
            .payment
            .count_locals
            .retain(|_, local| match local {
                CountLocal::Count(counted) => counted != &item,
                CountLocal::Holds(items) => items.iter().all(|(counted, _)| counted != &item),
            });
        let Some(bound) = self.guards.payment.counted_items.remove(&item) else {
            return;
        };
        let amount = sink.amount.and_then(static_number);
        if self.recipient_is_source(&sink.recipient)
            && amount.is_some_and(|amount| amount.is_finite() && amount >= 1.0 && amount <= bound)
        {
            self.guards.payment.paid_fixed_item = true;
        }
    }
}

/// A static count of at least one unit.
fn positive_count(expression: &Expression) -> Option<f64> {
    static_number(expression).filter(|count| count.is_finite() && *count >= 1.0)
}

/// The static path of a name or a value read below it through fixed keys,
/// as in `counts.iron` or `counts['iron']`.
fn local_read_path(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Var(Var::Name(name)) => Some(name.token().to_string()),
        Expression::Var(Var::Expression(variable)) => {
            let Prefix::Name(root) = variable.prefix() else {
                return None;
            };
            let mut path = root.token().to_string();
            for suffix in variable.suffixes() {
                path.push('.');
                path.push_str(&index_key(suffix)?);
            }
            Some(path)
        }
        _ => None,
    }
}

/// The fixed key of an index suffix: `.name` or `['name']`.
fn index_key(suffix: &Suffix) -> Option<String> {
    match suffix {
        Suffix::Index(Index::Dot { name, .. }) => Some(name.token().to_string()),
        Suffix::Index(Index::Brackets { expression, .. }) => constant_string(expression),
        _ => None,
    }
}

/// Splits a call of a dotted target, possibly followed by one fixed field
/// read from its result.
fn inventory_call(expression: &Expression) -> Option<InventoryCall<'_>> {
    let (prefix, suffixes): (_, Vec<&Suffix>) = match expression {
        Expression::FunctionCall(call) => (call.prefix(), call.suffixes().collect()),
        Expression::Var(Var::Expression(variable)) => {
            (variable.prefix(), variable.suffixes().collect())
        }
        _ => return None,
    };
    let Prefix::Name(root) = prefix else {
        return None;
    };
    let mut target = root.token().to_string();
    let mut arguments = None;
    let mut field = None;
    for suffix in suffixes {
        match (suffix, &arguments) {
            (Suffix::Index(_), None) => {
                target.push('.');
                target.push_str(&index_key(suffix)?);
            }
            (
                Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
                    arguments: list,
                    ..
                })),
                None,
            ) => {
                arguments = Some(list.iter().collect::<Vec<_>>());
            }
            (Suffix::Call(Call::MethodCall(method)), None) => {
                let FunctionArgs::Parentheses {
                    arguments: list, ..
                } = method.args()
                else {
                    return None;
                };
                target.push('.');
                target.push_str(&method.name().token().to_string());
                arguments = Some(list.iter().collect());
            }
            (Suffix::Index(_), Some(_)) if field.is_none() => {
                field = Some(index_key(suffix)?);
            }
            _ => return None,
        }
    }
    Some(InventoryCall {
        target,
        arguments: arguments?,
        field,
    })
}

/// The names of a table of at least two item name literals, each in lower
/// case and not a weapon, so a count table that `item_lists` declares keys
/// its counts by exactly these names.
fn listed_items(expression: &Expression) -> Option<Vec<String>> {
    let Expression::TableConstructor(table) = without_parentheses(expression) else {
        return None;
    };
    let mut items = Vec::new();
    for field in table.fields() {
        let Field::NoKey(value) = field else {
            return None;
        };
        let name = constant_string(value)?;
        if name.is_empty() || name != name.to_lowercase() || name.starts_with("weapon_") {
            return None;
        }
        items.push(name);
    }
    (items.len() >= 2).then_some(items)
}

/// Atoms of a condition below `and`, `or`, `not`, and parentheses.
fn collect_atoms<'a>(expression: &'a Expression, atoms: &mut Vec<&'a Expression>) {
    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => collect_atoms(expression, atoms),
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::And(_) | BinOp::Or(_),
            rhs,
        } => {
            collect_atoms(lhs, atoms);
            collect_atoms(rhs, atoms);
        }
        _ => atoms.push(expression),
    }
}
