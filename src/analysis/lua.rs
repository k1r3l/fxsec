use full_moon::{
    ast::{BinOp, Call, Expression, FunctionArgs, FunctionCall, Prefix, Suffix, UnOp},
    tokenizer::{TokenReference, TokenType},
};

pub const MAX_CONSTANT_STRING_BYTES: usize = 256;
pub const MAX_CONSTANT_EXPRESSION_DEPTH: usize = 64;

/// Evaluates the small, side-effect-free subset of Lua strings that manifests
/// and rules need. Unsupported expressions deliberately remain unresolved.
pub fn constant_string(expression: &Expression) -> Option<String> {
    constant_string_at_depth(expression, 0)
}

fn constant_string_at_depth(expression: &Expression, depth: usize) -> Option<String> {
    if depth > MAX_CONSTANT_EXPRESSION_DEPTH {
        return None;
    }

    match expression {
        Expression::String(token) => constant_string_token(token),
        Expression::Parentheses { expression, .. } => {
            constant_string_at_depth(expression, depth + 1)
        }
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::TwoDots(_),
            rhs,
        } => {
            let mut value = constant_string_at_depth(lhs, depth + 1)?;
            value.push_str(&constant_string_at_depth(rhs, depth + 1)?);
            (value.len() <= MAX_CONSTANT_STRING_BYTES).then_some(value)
        }
        _ => None,
    }
}

pub fn constant_string_token(token: &TokenReference) -> Option<String> {
    let TokenType::StringLiteral { literal, .. } = token.token().token_type() else {
        return None;
    };
    decode_lua_string(&literal.to_string())
}

/// Returns the statically-known dotted target of a direct Lua call.
/// Dynamic indexing and chained invocations intentionally remain unresolved.
pub fn static_call_target(call: &FunctionCall) -> Option<String> {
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
            Suffix::Call(_) => return Some(target),
            Suffix::Index(_) => return None,
            #[allow(unreachable_patterns)]
            _ => return None,
        }
    }
    None
}

/// Returns the expressions supplied to the first parenthesized call.
/// Lua's single-string shorthand has no expression node and is handled by
/// [`call_string_argument`].
pub fn call_arguments(call: &FunctionCall) -> Vec<&Expression> {
    first_call_arguments(call)
        .and_then(|arguments| match arguments {
            FunctionArgs::Parentheses { arguments, .. } => Some(arguments.iter().collect()),
            _ => None,
        })
        .unwrap_or_default()
}

/// Resolves a constant string call argument, including Lua's string-call shorthand.
pub fn call_string_argument(call: &FunctionCall, index: usize) -> Option<String> {
    match first_call_arguments(call)? {
        FunctionArgs::String(token) if index == 0 => constant_string_token(token),
        FunctionArgs::Parentheses { arguments, .. } => {
            constant_string(arguments.iter().nth(index)?)
        }
        _ => None,
    }
}

/// The arguments of the first plain call suffix, not of a method call.
pub fn first_call_arguments(call: &FunctionCall) -> Option<&FunctionArgs> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments),
        Suffix::Call(Call::MethodCall(_)) => None,
        _ => None,
    })
}

pub fn decode_lua_string(raw: &str) -> Option<String> {
    let mut output = String::new();
    let mut characters = raw.chars().peekable();

    while let Some(character) = characters.next() {
        if character != '\\' {
            output.push(character);
        } else {
            let escaped = characters.next()?;
            match escaped {
                'a' => output.push('\u{0007}'),
                'b' => output.push('\u{0008}'),
                'f' => output.push('\u{000c}'),
                'n' => output.push('\n'),
                'r' => output.push('\r'),
                't' => output.push('\t'),
                'v' => output.push('\u{000b}'),
                '\\' | '\"' | '\'' => output.push(escaped),
                'x' => {
                    let high = characters.next()?;
                    let low = characters.next()?;
                    output.push(char::from(
                        u8::from_str_radix(&format!("{high}{low}"), 16).ok()?,
                    ));
                }
                'z' => {
                    while characters
                        .peek()
                        .is_some_and(|character| character.is_whitespace())
                    {
                        let _ = characters.next();
                    }
                }
                digit if digit.is_ascii_digit() => {
                    let mut decimal = String::from(digit);
                    for _ in 0..2 {
                        let Some(next) = characters.peek().copied() else {
                            break;
                        };
                        if !next.is_ascii_digit() {
                            break;
                        }
                        decimal.push(next);
                        let _ = characters.next();
                    }
                    output.push(char::from(decimal.parse::<u8>().ok()?));
                }
                newline @ ('\n' | '\r') => output.push(newline),
                _ => return None,
            }
        }
        if output.len() > MAX_CONSTANT_STRING_BYTES {
            return None;
        }
    }

    Some(output)
}

/// Evaluates a numeric literal, possibly negated or parenthesized.
pub fn static_number(expression: &Expression) -> Option<f64> {
    match expression {
        Expression::Number(token) => token.token().to_string().parse().ok(),
        Expression::Parentheses { expression, .. } => static_number(expression),
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => static_number(expression).map(|value| -value),
        _ => None,
    }
}

/// The Lua truth of an expression whose value is known statically: `nil`
/// and `false` are false; `true`, numbers (including zero), strings
/// (including the empty string), tables and functions are true.
pub fn static_truth(expression: &Expression) -> Option<bool> {
    match expression {
        Expression::Symbol(token) => match token.token().to_string().as_str() {
            "true" => Some(true),
            "false" | "nil" => Some(false),
            _ => None,
        },
        Expression::Number(_)
        | Expression::String(_)
        | Expression::TableConstructor(_)
        | Expression::Function(_) => Some(true),
        Expression::Parentheses { expression, .. } => static_truth(expression),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use full_moon::ast::{LocalAssignment, Stmt};

    use super::*;
    use crate::frontend::lua::parse_source;

    /// Parses `local value = <expression>` and passes the expression to `check`.
    fn with_expression<T>(source: &str, check: impl FnOnce(&Expression) -> T) -> T {
        let parsed = parse_source(&format!("local value = {source}")).expect("source should parse");
        let Some(Stmt::LocalAssignment(assignment)) = parsed.ast.nodes().stmts().next() else {
            panic!("expected a local assignment");
        };
        let assignment: &LocalAssignment = assignment;
        check(assignment.expressions().iter().next().expect("one value"))
    }

    #[test]
    fn static_number_reads_negated_and_parenthesized_literals() {
        assert_eq!(with_expression("(-(2))", static_number), Some(-2.0));
        assert_eq!(with_expression("1.5", static_number), Some(1.5));
        assert_eq!(with_expression("amount", static_number), None);
        assert_eq!(with_expression("1 + 1", static_number), None);
    }

    #[test]
    fn static_truth_follows_lua_truthiness() {
        for truthy in ["true", "0", "''", "{}", "function() end", "(1)"] {
            assert_eq!(
                with_expression(truthy, static_truth),
                Some(true),
                "{truthy}"
            );
        }
        for falsy in ["false", "nil", "(nil)"] {
            assert_eq!(with_expression(falsy, static_truth), Some(false), "{falsy}");
        }
        for unknown in ["value", "not value", "f()"] {
            assert_eq!(with_expression(unknown, static_truth), None, "{unknown}");
        }
    }
}
