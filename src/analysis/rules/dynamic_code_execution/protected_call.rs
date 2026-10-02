use full_moon::ast::{Expression, FunctionArgs, FunctionCall};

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
