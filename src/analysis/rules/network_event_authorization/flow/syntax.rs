//! Syntax helpers for the flow: call targets and arguments, condition
//! structure, and static values.

use full_moon::ast::{
    BinOp, Block, Call, Expression, FunctionArgs, FunctionCall, LastStmt, NumericFor, Prefix,
    Suffix, UnOp, Var,
};

use crate::analysis::lua::constant_string;
pub(super) use crate::analysis::lua::{static_number, static_truth};

pub(super) fn block_returns(block: &Block) -> bool {
    matches!(block.last_stmt(), Some(LastStmt::Return(_)))
}

pub(super) fn condition_proves(
    condition: &Expression,
    truth: bool,
    atom: &impl Fn(&Expression, bool) -> bool,
) -> bool {
    match condition {
        Expression::Parentheses { expression, .. } => condition_proves(expression, truth, atom),
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => condition_proves(expression, !truth, atom),
        Expression::BinaryOperator {
            lhs,
            binop: full_moon::ast::BinOp::And(_),
            rhs,
        } => {
            if truth {
                condition_proves(lhs, true, atom) || condition_proves(rhs, true, atom)
            } else {
                condition_proves(lhs, false, atom) && condition_proves(rhs, false, atom)
            }
        }
        Expression::BinaryOperator {
            lhs,
            binop: full_moon::ast::BinOp::Or(_),
            rhs,
        } => {
            if truth {
                condition_proves(lhs, true, atom) && condition_proves(rhs, true, atom)
            } else {
                condition_proves(lhs, false, atom) || condition_proves(rhs, false, atom)
            }
        }
        _ => atom(condition, truth),
    }
}

pub(super) fn comparison_proves_not_greater(
    binop: &BinOp,
    truth: bool,
    measured_on_left: bool,
) -> bool {
    if measured_on_left {
        matches!(
            (binop, truth),
            (BinOp::GreaterThan(_) | BinOp::GreaterThanEqual(_), false)
                | (BinOp::LessThan(_) | BinOp::LessThanEqual(_), true)
        )
    } else {
        matches!(
            (binop, truth),
            (BinOp::LessThan(_) | BinOp::LessThanEqual(_), false)
                | (BinOp::GreaterThan(_) | BinOp::GreaterThanEqual(_), true)
        )
    }
}

pub(super) fn direct_checked_call(condition: &Expression) -> Option<&Expression> {
    match condition {
        Expression::Parentheses { expression, .. }
        | Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => direct_checked_call(expression),
        Expression::FunctionCall(_) => Some(condition),
        _ => None,
    }
}

pub(super) fn boolean_literal(expression: &Expression) -> Option<bool> {
    let Expression::Symbol(token) = expression else {
        return None;
    };
    match token.token().to_string().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

pub(super) fn numeric_for_runs(statement: &NumericFor) -> Option<bool> {
    let (Some(start), Some(end)) = (
        static_number(statement.start()),
        static_number(statement.end()),
    ) else {
        return None;
    };
    let step = match statement.step() {
        Some(expression) => static_number(expression)?,
        None => 1.0,
    };
    if !start.is_finite() || !end.is_finite() || !step.is_finite() || step == 0.0 {
        return None;
    }
    Some((end - start) / step >= 0.0)
}

pub(super) fn without_parentheses(mut expression: &Expression) -> &Expression {
    while let Expression::Parentheses {
        expression: inner, ..
    } = expression
    {
        expression = inner;
    }
    expression
}

/// The dotted target of a call, where a method call `a:b()` reads as
/// `a.b`.
pub(super) fn call_or_method_target(call: &FunctionCall) -> Option<String> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut target = name.token().to_string();
    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                target.push('.');
                target.push_str(&name.token().to_string());
            }
            Suffix::Call(Call::AnonymousCall(_)) => return Some(target),
            Suffix::Call(Call::MethodCall(method)) => {
                target.push('.');
                target.push_str(&method.name().token().to_string());
                return Some(target);
            }
            Suffix::Index(_) => return None,
            _ => return None,
        }
    }
    None
}

pub(super) fn policy_call_target(call: &FunctionCall) -> Option<String> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut target = name.token().to_string();
    let mut suffixes = call.suffixes().peekable();
    while let Some(suffix) = suffixes.next() {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                target.push('.');
                target.push_str(&name.token().to_string());
            }
            Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                let part = constant_string(expression)?;
                // Resource names after `exports` may contain `-`.
                let allows_dash = target == "exports";
                if part.is_empty()
                    || !part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || byte == b'_'
                            || (allows_dash && byte == b'-')
                    })
                {
                    return None;
                }
                target.push('.');
                target.push_str(&part);
            }
            Suffix::Call(Call::AnonymousCall(_)) => {
                return suffixes.peek().is_none().then_some(target);
            }
            Suffix::Call(Call::MethodCall(method)) => {
                target.push('.');
                target.push_str(&method.name().token().to_string());
                return suffixes.peek().is_none().then_some(target);
            }
            _ => return None,
        }
    }
    None
}

/// The explicit arguments of a plain or method call; a method call's
/// implicit receiver is not included.
pub(super) fn call_or_method_arguments(call: &FunctionCall) -> Vec<&Expression> {
    call.suffixes()
        .find_map(|suffix| match suffix {
            Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. })) => {
                Some(arguments.iter().collect())
            }
            Suffix::Call(Call::MethodCall(method)) => match method.args() {
                FunctionArgs::Parentheses { arguments, .. } => Some(arguments.iter().collect()),
                _ => Some(Vec::new()),
            },
            _ => None,
        })
        .unwrap_or_default()
}

pub(super) fn variable_root_name(variable: &full_moon::ast::VarExpression) -> Option<String> {
    match variable.prefix() {
        Prefix::Name(name) => Some(name.token().to_string()),
        Prefix::Expression(_) => None,
        _ => None,
    }
}

pub(super) fn static_field_path(variable: &full_moon::ast::VarExpression) -> Option<String> {
    let mut path = variable_root_name(variable)?;
    for suffix in variable.suffixes() {
        let Suffix::Index(full_moon::ast::Index::Dot { name, .. }) = suffix else {
            return None;
        };
        path.push('.');
        path.push_str(&name.token().to_string());
    }
    Some(path)
}

/// The static path of a name or a value read below it, where a call without
/// arguments appears as `()`, so `xPlayer.getJob().name` and
/// `xPlayer.getGroup()` keep their getter calls. Method calls, calls with
/// arguments, and computed indexes are not static.
pub(super) fn static_accessor_path(expression: &Expression) -> Option<String> {
    let (prefix, suffixes): (_, Vec<&Suffix>) = match without_parentheses(expression) {
        Expression::Var(Var::Name(name)) => return Some(name.token().to_string()),
        Expression::Var(Var::Expression(variable)) => {
            (variable.prefix(), variable.suffixes().collect())
        }
        Expression::FunctionCall(call) => (call.prefix(), call.suffixes().collect()),
        _ => return None,
    };
    let Prefix::Name(name) = prefix else {
        return None;
    };
    let mut path = name.token().to_string();
    for suffix in suffixes {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                path.push('.');
                path.push_str(&name.token().to_string());
            }
            Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))
                if arguments.is_empty() && !path.ends_with(')') =>
            {
                path.push_str("()");
            }
            _ => return None,
        }
    }
    Some(path)
}

/// Whether `block` calls `Wait`, `Citizen.Wait`, `Citizen.Await` or a
/// `.await` function outside the functions it defines.
pub(super) fn block_may_yield(block: &Block) -> bool {
    use full_moon::visitors::{Visit, Visitor};

    #[derive(Default)]
    struct YieldFinder {
        found: bool,
        function_depth: usize,
    }

    impl Visitor for YieldFinder {
        fn visit_function_body(&mut self, _: &full_moon::ast::FunctionBody) {
            self.function_depth += 1;
        }

        fn visit_function_body_end(&mut self, _: &full_moon::ast::FunctionBody) {
            self.function_depth -= 1;
        }

        fn visit_function_call(&mut self, call: &FunctionCall) {
            if self.function_depth == 0
                && call_or_method_target(call).is_some_and(|target| {
                    matches!(target.as_str(), "Wait" | "Citizen.Wait" | "Citizen.Await")
                        || target.ends_with(".await")
                })
            {
                self.found = true;
            }
        }
    }

    let mut finder = YieldFinder::default();
    block.visit(&mut finder);
    finder.found
}

/// Whether `block`, or any function it defines, has a `return` statement.
pub(super) fn block_contains_return(block: &Block) -> bool {
    use full_moon::visitors::{Visit, Visitor};

    #[derive(Default)]
    struct ReturnFinder {
        found: bool,
    }

    impl Visitor for ReturnFinder {
        fn visit_return(&mut self, _: &full_moon::ast::Return) {
            self.found = true;
        }
    }

    let mut finder = ReturnFinder::default();
    block.visit(&mut finder);
    finder.found
}

/// Whether `block`, or any function it defines, assigns to `name` or
/// declares a local of that name.
pub(super) fn block_binds_name(block: &Block, name: &str) -> bool {
    use full_moon::visitors::{Visit, Visitor};

    struct BindingFinder<'a> {
        name: &'a str,
        found: bool,
    }

    impl Visitor for BindingFinder<'_> {
        fn visit_assignment(&mut self, assignment: &full_moon::ast::Assignment) {
            self.found |= assignment.variables().iter().any(|variable| {
                matches!(variable, Var::Name(token) if token.token().to_string() == self.name)
            });
        }

        fn visit_local_assignment(&mut self, assignment: &full_moon::ast::LocalAssignment) {
            self.found |= assignment
                .names()
                .iter()
                .any(|token| token.token().to_string() == self.name);
        }
    }

    let mut finder = BindingFinder { name, found: false };
    block.visit(&mut finder);
    finder.found
}
