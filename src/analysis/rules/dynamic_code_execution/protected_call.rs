use full_moon::ast::{Expression, FunctionArgs, FunctionCall};

/// Returns the callback argument supplied to Lua's protected-call helpers.
///
/// `pcall` and `xpcall` preserve the callback's return values after the status result.
/// Other callback APIs are deliberately not modeled: their return-value contracts cannot be
/// inferred safely without interprocedural analysis.
pub(super) fn callback_argument(call: &FunctionCall) -> Option<(&'static str, &Expression)> {
    let helper = match super::static_call_target(call).as_deref() {
        Some("pcall") => "pcall",
        Some("xpcall") => "xpcall",
        _ => return None,
    };

    let FunctionArgs::Parentheses { arguments, .. } = super::first_call_arguments(call)? else {
        return None;
    };
    Some((helper, arguments.iter().next()?))
}
