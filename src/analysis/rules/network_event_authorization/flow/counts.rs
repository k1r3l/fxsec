//! Item count checks, such as `exports.ox_inventory:Search(source, 'count',
//! 'iron') >= 2`, that prove an unchecked removal of the counted item
//! succeeds, so the removal can pay for a fixed grant.

use full_moon::ast::{BinOp, Call, Expression, FunctionArgs, Prefix, Suffix, UnOp, Var};

use crate::analysis::lua::constant_string;

use super::{
    FlowVisitor, ValueFact,
    sinks::SinkCall,
    syntax::{condition_proves, static_field_path, static_number, without_parentheses},
};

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

    /// The item key of an expression that reads how many units of a
    /// server-fixed item the triggering client holds, through a configured
    /// count contract or a local bound to such a read.
    pub(super) fn count_read(&self, expression: &Expression) -> Option<String> {
        let expression = without_parentheses(expression);
        if let Expression::Var(Var::Name(name)) = expression {
            return self
                .guards
                .count_locals
                .get(&name.token().to_string())
                .cloned();
        }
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
                (Suffix::Index(full_moon::ast::Index::Dot { name, .. }), None) => {
                    target.push('.');
                    target.push_str(&name.token().to_string());
                }
                (Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }), None) => {
                    let key = constant_string(expression)?;
                    target.push('.');
                    target.push_str(&key);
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
                (Suffix::Index(full_moon::ast::Index::Dot { name, .. }), Some(_))
                    if field.is_none() =>
                {
                    field = Some(name.token().to_string());
                }
                _ => return None,
            }
        }
        let arguments = arguments?;
        let target = self.canonical_target(target);
        let spec = if let Some(spec) = self.policy.inventory_count(&target) {
            if self.is_shadowed_root(&target)
                || self.is_rebound_target(&target)
                || !spec.arguments.recipient().is_some_and(|index| {
                    arguments
                        .get(index)
                        .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource)
                })
            {
                return None;
            }
            spec
        } else {
            let (receiver, spec) = self.policy.inventory_count_method(&target)?;
            if !self.is_player_receiver(receiver)
                || self.guards.shop_player.as_deref() != Some(receiver)
            {
                return None;
            }
            spec
        };
        if spec.field != field
            || spec.selector.as_ref().is_some_and(|selector| {
                arguments
                    .get(selector.index())
                    .and_then(|argument| constant_string(argument))
                    .as_deref()
                    != Some(selector.value.as_str())
            })
        {
            return None;
        }
        self.fixed_item_key(arguments.get(spec.arguments.item())?)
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

    /// Records the item counts that `condition` proves on the path where it
    /// evaluates to `desired_truth`.
    pub(super) fn record_count_checks(&mut self, condition: &Expression, desired_truth: bool) {
        let mut atoms = Vec::new();
        collect_comparisons(condition, &mut atoms);
        for atom in atoms {
            for truth in [true, false] {
                let Some((item, bound)) = self.count_lower_bound(atom, truth) else {
                    continue;
                };
                if condition_proves(condition, desired_truth, &|candidate, candidate_truth| {
                    std::ptr::eq(candidate, atom) && candidate_truth == truth
                }) {
                    let known = self.guards.counted_items.entry(item).or_insert(0.0);
                    *known = known.max(bound);
                }
            }
        }
    }

    /// Records that `name` holds a count read, so `name >= 2` is a count
    /// check.
    pub(super) fn record_count_local(&mut self, name: &str, expression: &Expression) {
        if let Some(item) = self.count_read(expression) {
            self.guards.count_locals.insert(name.to_owned(), item);
        }
    }

    pub(super) fn invalidate_count_local(&mut self, name: &str) {
        self.guards.count_locals.remove(name);
    }

    /// A removal of a counted item from the triggering client consumes the
    /// proven count. A removal of at most that many units cannot fail, so it
    /// pays for one fixed grant, like a checked removal.
    pub(super) fn observe_counted_removal(&mut self, sink: &SinkCall) {
        let Some(item) = sink.item.and_then(|item| self.fixed_item_key(item)) else {
            return;
        };
        let Some(bound) = self.guards.counted_items.remove(&item) else {
            return;
        };
        let amount = sink.amount.and_then(static_number);
        if self.recipient_is_source(&sink.recipient)
            && amount.is_some_and(|amount| amount.is_finite() && amount >= 1.0 && amount <= bound)
        {
            self.guards.paid_fixed_item = true;
        }
    }
}

/// Comparison atoms of a condition, below `and`, `or`, `not`, and
/// parentheses.
fn collect_comparisons<'a>(expression: &'a Expression, atoms: &mut Vec<&'a Expression>) {
    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => collect_comparisons(expression, atoms),
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::And(_) | BinOp::Or(_),
            rhs,
        } => {
            collect_comparisons(lhs, atoms);
            collect_comparisons(rhs, atoms);
        }
        Expression::BinaryOperator { .. } => atoms.push(expression),
        _ => {}
    }
}
