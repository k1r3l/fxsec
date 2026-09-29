use full_moon::ast::{Call, Expression, FunctionArgs, FunctionCall, Suffix};

use crate::analysis::Severity;

/// A local, syntax-only assessment of the source passed to a dynamic execution builtin.
///
/// It deliberately does not infer values through variables or functions. In particular,
/// `LoadResourceFile` and the builtin itself can be shadowed; resolving that requires richer
/// semantic analysis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DynamicExecutionRisk {
    StaticLiteral,
    ObfuscatedLiteral,
    UnknownSource,
    ResourceFile,
    SuspiciousResourceFile,
    RemoteHttp,
}

impl DynamicExecutionRisk {
    pub(super) fn severity(self) -> Severity {
        match self {
            Self::StaticLiteral => Severity::Low,
            Self::ObfuscatedLiteral | Self::SuspiciousResourceFile => Severity::High,
            Self::UnknownSource | Self::ResourceFile => Severity::Medium,
            Self::RemoteHttp => Severity::Critical,
        }
    }

    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::StaticLiteral => "The supplied source is a static literal.",
            Self::ObfuscatedLiteral => {
                "The supplied source is statically constructed with an obfuscation primitive."
            }
            Self::UnknownSource => "The supplied source has unknown provenance.",
            Self::ResourceFile => "The supplied source is loaded from a local Lua resource file.",
            Self::SuspiciousResourceFile => {
                "The supplied source is extracted from a non-Lua resource asset or a large byte offset."
            }
            Self::RemoteHttp => "The supplied source is an HTTP response callback parameter.",
        }
    }
}

pub(super) fn classify(call: &FunctionCall) -> DynamicExecutionRisk {
    match super::first_call_arguments(call) {
        Some(FunctionArgs::String(source)) if source.to_string().contains('\\') => {
            DynamicExecutionRisk::ObfuscatedLiteral
        }
        Some(FunctionArgs::String(_)) => DynamicExecutionRisk::StaticLiteral,
        Some(FunctionArgs::Parentheses { arguments, .. }) => arguments
            .iter()
            .next()
            .map(classify_source_expression)
            .unwrap_or(DynamicExecutionRisk::UnknownSource),
        Some(FunctionArgs::TableConstructor(_)) | None => DynamicExecutionRisk::UnknownSource,
        #[allow(unreachable_patterns)]
        Some(_) => DynamicExecutionRisk::UnknownSource,
    }
}

fn classify_source_expression(expression: &Expression) -> DynamicExecutionRisk {
    match expression {
        expression if super::constant_string(expression).is_some() => {
            if source_is_obfuscated(expression) {
                DynamicExecutionRisk::ObfuscatedLiteral
            } else {
                DynamicExecutionRisk::StaticLiteral
            }
        }
        Expression::Parentheses { expression, .. } => classify_source_expression(expression),
        Expression::FunctionCall(source)
            if super::static_call_target(source).as_deref() == Some("LoadResourceFile") =>
        {
            resource_file_risk(source)
        }
        _ => DynamicExecutionRisk::UnknownSource,
    }
}

fn source_is_obfuscated(expression: &Expression) -> bool {
    match expression {
        Expression::String(token) => token.to_string().contains('\\'),
        Expression::Parentheses { expression, .. } => source_is_obfuscated(expression),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            source_is_obfuscated(lhs) || source_is_obfuscated(rhs)
        }
        Expression::FunctionCall(call) => match super::static_call_target(call).as_deref() {
            Some("string.char" | "table.concat") => true,
            Some("tostring") => false,
            _ => true,
        },
        _ => false,
    }
}

fn resource_file_risk(call: &FunctionCall) -> DynamicExecutionRisk {
    let Some(FunctionArgs::Parentheses { arguments, .. }) = super::first_call_arguments(call)
    else {
        return DynamicExecutionRisk::ResourceFile;
    };

    let non_lua_extension = arguments
        .iter()
        .nth(1)
        .and_then(super::constant_string)
        .and_then(|path| {
            path.value
                .rsplit_once('.')
                .map(|(_, extension)| extension.to_owned())
        })
        .is_some_and(|extension| !extension.eq_ignore_ascii_case("lua"));

    let large_substring_offset = call.suffixes().any(|suffix| {
        let Suffix::Call(Call::MethodCall(method)) = suffix else {
            return false;
        };
        if method.name().token().to_string() != "sub" {
            return false;
        }
        let FunctionArgs::Parentheses { arguments, .. } = method.args() else {
            return false;
        };
        arguments
            .iter()
            .next()
            .and_then(|argument| match argument {
                Expression::Number(number) => super::parse_lua_integer(&number.token().to_string()),
                _ => None,
            })
            .is_some_and(|offset| offset >= 4_096)
    });

    if non_lua_extension || large_substring_offset {
        DynamicExecutionRisk::SuspiciousResourceFile
    } else {
        DynamicExecutionRisk::ResourceFile
    }
}
