use std::collections::HashSet;

use full_moon::{
    ast::{Call, Expression, Field, FunctionArgs, FunctionCall, Suffix},
    node::Node,
    visitors::Visitor,
};

use crate::analysis::{Finding, Location, Resource, Rule, RuleMetadata, Severity};

const RULE_ID: &str = "FXSEC002";

/// Detects server-side Lua sources that are unintentionally distributed to clients through
/// the `files` manifest directive.
pub struct InsecureFxmanifestRule;

impl Rule for InsecureFxmanifestRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: RULE_ID,
            slug: "insecure-fxmanifest-exposure",
            title: "Server-side file exposed through fxmanifest",
            description: "Detects server-side Lua paths declared in the client-distributed `files` fxmanifest directive.",
            severity: "low-high",
        }
    }

    fn analyze(&self, resource: &Resource) -> Vec<Finding> {
        resource
            .manifests()
            .iter()
            .flat_map(analyze_manifest)
            .collect()
    }
}

fn analyze_manifest(manifest: &crate::analysis::ResourceManifest) -> Vec<Finding> {
    let mut visitor = ManifestVisitor::default();
    visitor.visit_ast(manifest.ast());

    let declared_server_paths = visitor
        .server_paths
        .iter()
        .map(|path| normalize_manifest_path(&path.value))
        .collect::<HashSet<_>>();

    visitor
        .files_paths
        .into_iter()
        .filter_map(|file| {
            let normalized = normalize_manifest_path(&file.value);
            let explicit_server_script = declared_server_paths.contains(&normalized);
            let server_convention = looks_like_server_path(&normalized);
            if !explicit_server_script && !server_convention {
                return None;
            }

            let (severity, message) = if explicit_server_script {
                (
                    Severity::High,
                    format!(
                        "Server script `{}` is also declared in `files`, which distributes it to clients. Remove it from `files` unless client disclosure is intentional.",
                        file.value
                    ),
                )
            } else {
                (
                    Severity::Low,
                    format!(
                        "Path `{}` is declared in client-distributed `files` and matches a server-side naming convention. Verify that it contains no server-only code or data.",
                        file.value
                    ),
                )
            };

            Some(Finding {
                rule_id: RULE_ID,
                severity,
                message,
                location: Location {
                    path: manifest.path().to_path_buf(),
                    line: file.line,
                    column: file.column,
                },
            })
        })
        .collect()
}

#[derive(Default)]
struct ManifestVisitor {
    files_paths: Vec<ManifestPath>,
    server_paths: Vec<ManifestPath>,
}

impl Visitor for ManifestVisitor {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Some(name) = static_call_name(call) else {
            return;
        };
        let Some(arguments) = first_call_arguments(call) else {
            return;
        };

        let paths = literal_paths(arguments, call);
        match name.as_str() {
            "files" => self.files_paths.extend(paths),
            "server_script" | "server_scripts" => self.server_paths.extend(paths),
            _ => {}
        }
    }
}

#[derive(Debug)]
struct ManifestPath {
    value: String,
    line: usize,
    column: usize,
}

fn static_call_name(call: &FunctionCall) -> Option<String> {
    let full_moon::ast::Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut suffixes = call.suffixes();
    match suffixes.next()? {
        Suffix::Call(Call::AnonymousCall(_)) if suffixes.next().is_none() => {
            Some(name.token().to_string())
        }
        _ => None,
    }
}

fn first_call_arguments(call: &FunctionCall) -> Option<&FunctionArgs> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments),
        Suffix::Call(Call::MethodCall(_)) => None,
        _ => None,
    })
}

fn literal_paths(arguments: &FunctionArgs, call: &FunctionCall) -> Vec<ManifestPath> {
    match arguments {
        FunctionArgs::String(token) => literal_string(token.token().to_string())
            .map_or_else(Vec::new, |value| vec![manifest_path(value, call)]),
        FunctionArgs::TableConstructor(table) => table
            .fields()
            .into_iter()
            .filter_map(|field| match field {
                Field::NoKey(expression) => literal_expression_path(expression),
                _ => None,
            })
            .collect(),
        FunctionArgs::Parentheses { arguments, .. } => arguments
            .iter()
            .filter_map(literal_expression_path)
            .collect(),
        _ => Vec::new(),
    }
}

fn literal_expression_path(expression: &Expression) -> Option<ManifestPath> {
    let Expression::String(token) = expression else {
        return None;
    };
    let value = literal_string(token.token().to_string())?;
    Some(manifest_path(value, expression))
}

fn manifest_path(value: String, node: &impl Node) -> ManifestPath {
    let position = node.start_position().unwrap_or_default();
    ManifestPath {
        value,
        line: position.line(),
        column: position.character() + 1,
    }
}

fn literal_string(raw: String) -> Option<String> {
    let quote = raw.chars().next()?;
    if !matches!(quote, '\'' | '"') || !raw.ends_with(quote) || raw.len() < 2 {
        return None;
    }
    Some(raw[1..raw.len() - 1].to_owned())
}

fn normalize_manifest_path(path: &str) -> String {
    path.trim_start_matches("./").replace('\\', "/")
}

fn looks_like_server_path(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    path.starts_with("server/") || file_name == "server.lua" || file_name.starts_with("sv_")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use full_moon::parse;

    use crate::analysis::{Resource, ResourceManifest, Rule, Severity};

    use super::InsecureFxmanifestRule;

    #[test]
    fn detects_unsafe_manifest_file_exposure() {
        let source = include_str!("../../../fixtures/positive/fxmanifest.lua");
        let ast = parse(source).expect("fixture should parse");
        let manifest = ResourceManifest::new(
            PathBuf::from("fixture-resource"),
            PathBuf::from("fixture-resource/fxmanifest.lua"),
            ast,
        );
        let resource = Resource::new(PathBuf::from("fixture-resource"), Vec::new())
            .with_manifests(vec![manifest]);

        let findings = InsecureFxmanifestRule.analyze(&resource);

        assert_eq!(findings.len(), 6);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.severity == Severity::High)
                .count(),
            2
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.severity == Severity::Low)
                .count(),
            4
        );
        assert!(
            findings
                .iter()
                .all(|finding| !finding.message.contains("client/modules"))
        );
    }
}
