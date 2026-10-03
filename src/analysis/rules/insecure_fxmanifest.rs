use std::collections::{HashMap, HashSet};

use crate::analysis::{
    Finding, Location, ManifestEntry, ManifestSection, Resource, Rule, RuleMetadata, Severity,
};

const RULE_ID: &str = "FXSEC002";

pub struct InsecureFxmanifestRule;

impl Rule for InsecureFxmanifestRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: RULE_ID,
            slug: "insecure-fxmanifest-exposure",
            title: "Server-side file exposed through fxmanifest",
            description: "Detects server-side files or secrets exposed through client-downloadable fxmanifest entries.",
            severity: "info-critical",
        }
    }

    fn analyze(&self, resource: &Resource) -> Vec<Finding> {
        resource
            .manifests()
            .iter()
            .flat_map(|manifest| analyze_manifest(resource, manifest))
            .collect()
    }
}

const MAX_SECRET_FILE_BYTES: usize = 1_048_576;

fn analyze_manifest(
    resource: &Resource,
    manifest: &crate::analysis::ResourceManifest,
) -> Vec<Finding> {
    let model = manifest.model();
    let mut findings = model
        .unresolved
        .iter()
        .map(|entry| finding(
            manifest,
            entry,
            Severity::Info,
            "Manifest entry could not be resolved statically. Verify its client-exposure impact manually.",
        ))
        .collect::<Vec<_>>();

    let server_entries = model.server.iter().collect::<Vec<_>>();
    let server = expand_entries(resource, manifest, &server_entries, &mut findings);
    let mut client_entries = Vec::new();
    client_entries.extend(model.files.iter());
    client_entries.extend(model.client.iter());
    client_entries.extend(model.shared.iter());
    let client = expand_entries(resource, manifest, &client_entries, &mut findings);

    if !model.server_only {
        let server_paths = server
            .values()
            .flat_map(|paths| paths.iter().cloned())
            .collect::<HashSet<_>>();
        let mut reported = HashSet::new();
        for (entry, paths) in &client {
            for path in paths {
                if server_paths.contains(path)
                    && reported.insert((entry.line, entry.column, path.clone()))
                {
                    findings.push(finding(
                        manifest,
                        entry,
                        Severity::High,
                        format!(
                            "Server script `{path}` is exposed through `{}`. Remove the client-visible entry unless disclosure is intentional.",
                            section_name(entry.section)
                        ),
                    ));
                } else if looks_like_server_path(path)
                    && reported.insert((entry.line, entry.column, path.clone()))
                {
                    findings.push(finding(
                        manifest,
                        entry,
                        Severity::Low,
                        format!(
                            "Client-visible path `{path}` matches a server-side naming convention. Verify that it contains no server-only code or data."
                        ),
                    ));
                }
            }
        }
        findings.extend(secret_findings(resource, manifest, &client));
    }

    for entry in model.ui_pages.iter().chain(model.data_files.iter()) {
        if is_external_path(&entry.value) {
            continue;
        }
        let referenced = expand_entry(resource, entry);
        let client_paths = client
            .values()
            .flat_map(|paths| paths.iter())
            .collect::<HashSet<_>>();
        for path in referenced {
            if !client_paths.contains(&path) {
                findings.push(finding(
                    manifest,
                    entry,
                    Severity::Info,
                    format!(
                        "{} target `{path}` is not declared in a client-visible entry.",
                        section_name(entry.section)
                    ),
                ));
            }
        }
    }
    findings
}

fn expand_entries<'a>(
    resource: &Resource,
    manifest: &crate::analysis::ResourceManifest,
    entries: &[&'a ManifestEntry],
    findings: &mut Vec<Finding>,
) -> HashMap<&'a ManifestEntry, Vec<String>> {
    entries
        .iter()
        .map(|entry| {
            let paths = expand_entry(resource, entry);
            if paths.is_empty() && !is_external_path(&entry.value) {
                findings.push(finding(
                    manifest,
                    entry,
                    Severity::Info,
                    format!(
                        "Manifest pattern `{}` does not match any file in this resource.",
                        entry.value
                    ),
                ));
            }
            (*entry, paths)
        })
        .collect()
}

fn expand_entry(resource: &Resource, entry: &ManifestEntry) -> Vec<String> {
    if is_external_path(&entry.value) {
        return Vec::new();
    }
    let pattern = normalize_manifest_path(&entry.value);
    resource
        .file_index()
        .iter()
        .map(|file| file.relative_path())
        .filter(|path| glob_matches(&pattern, path))
        .map(ToOwned::to_owned)
        .collect()
}

fn secret_findings(
    resource: &Resource,
    manifest: &crate::analysis::ResourceManifest,
    client: &HashMap<&ManifestEntry, Vec<String>>,
) -> Vec<Finding> {
    let mut entries_by_path = HashMap::new();
    for (entry, paths) in client {
        for path in paths {
            entries_by_path.entry(path).or_insert(*entry);
        }
    }
    entries_by_path
        .into_iter()
        .filter_map(|(path, entry)| {
            let file = resource.file_index().iter().find(|file| file.relative_path() == path)?;
            if file.size() > MAX_SECRET_FILE_BYTES as u64 {
                return Some(finding(
                    manifest,
                    entry,
                    Severity::Info,
                    format!("Client-visible file `{path}` was not inspected for secrets because it exceeds the {MAX_SECRET_FILE_BYTES}-byte limit."),
                ));
            }
            let bytes = resource.read_file_limited(&path, MAX_SECRET_FILE_BYTES)?;
            let text = std::str::from_utf8(&bytes).ok()?;
            let (line, column, kind) = find_secret(text)?;
            Some(Finding {
                rule_id: RULE_ID,
                severity: Severity::Critical,
                message: format!("Client-visible file `{path}` contains a likely {kind}. Move the secret to server-only configuration and rotate it."),
                location: Location {
                    path: file.path().to_path_buf(),
                    line,
                    column,
                    end_line: None,
                    end_column: None,
                },
            })
        })
        .collect()
}

fn find_secret(text: &str) -> Option<(usize, usize, &'static str)> {
    const MARKERS: [(&str, &str); 5] = [
        ("https://discord.com/api/webhooks/", "Discord webhook"),
        ("https://discordapp.com/api/webhooks/", "Discord webhook"),
        ("mysql://", "database connection string"),
        ("postgres://", "database connection string"),
        ("mongodb://", "database connection string"),
    ];
    for (line_index, line) in text.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for (marker, kind) in MARKERS {
            if let Some(column) = lower.find(marker) {
                return Some((line_index + 1, column + 1, kind));
            }
        }
        for marker in ["api_key", "apikey", "access_token", "client_secret"] {
            if let Some(column) = lower.find(marker) {
                if line[column..].contains('=') {
                    return Some((line_index + 1, column + 1, "API credential"));
                }
            }
        }
    }
    None
}

fn finding(
    manifest: &crate::analysis::ResourceManifest,
    entry: &ManifestEntry,
    severity: Severity,
    message: impl Into<String>,
) -> Finding {
    Finding {
        rule_id: RULE_ID,
        severity,
        message: message.into(),
        location: Location {
            path: manifest.path().to_path_buf(),
            line: entry.line,
            column: entry.column,
            end_line: Some(entry.end_line),
            end_column: Some(entry.end_column),
        },
    }
}

fn normalize_manifest_path(path: &str) -> String {
    path.trim_start_matches("./").replace('\\', "/")
}

fn is_external_path(path: &str) -> bool {
    path.starts_with('@') || path.contains("://")
}

fn section_name(section: ManifestSection) -> &'static str {
    match section {
        ManifestSection::Server => "server_script",
        ManifestSection::Client => "client_script",
        ManifestSection::Shared => "shared_script",
        ManifestSection::Files => "files",
        ManifestSection::UiPage => "ui_page",
        ManifestSection::DataFile => "data_file",
    }
}

fn glob_matches(pattern: &str, path: &str) -> bool {
    fn matches(
        pattern: &[u8],
        path: &[u8],
        p: usize,
        s: usize,
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(result) = memo.get(&(p, s)) {
            return *result;
        }
        let result = if p == pattern.len() {
            s == path.len()
        } else if pattern[p] == b'*' {
            if pattern.get(p + 1) == Some(&b'*') {
                let next = p + 2;
                if pattern.get(next) == Some(&b'/') {
                    matches(pattern, path, next + 1, s, memo)
                        || (s < path.len() && matches(pattern, path, p, s + 1, memo))
                } else {
                    (s..=path.len()).any(|next_s| matches(pattern, path, next, next_s, memo))
                }
            } else {
                matches(pattern, path, p + 1, s, memo)
                    || (s < path.len() && path[s] != b'/' && matches(pattern, path, p, s + 1, memo))
            }
        } else {
            s < path.len() && pattern[p] == path[s] && matches(pattern, path, p + 1, s + 1, memo)
        };
        memo.insert((p, s), result);
        result
    }
    matches(
        pattern.as_bytes(),
        path.as_bytes(),
        0,
        0,
        &mut HashMap::new(),
    )
}

fn looks_like_server_path(path: &str) -> bool {
    let normalized = path.to_ascii_lowercase();
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    normalized.split('/').any(|component| component == "server")
        || file_name == "server.lua"
        || file_name.starts_with("sv_")
        || file_name.contains("_server.")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        analysis::{Resource, ResourceFile, ResourceManifest, Rule, Severity},
        frontend::lua::parse_source,
    };

    use super::InsecureFxmanifestRule;

    #[test]
    fn detects_unsafe_manifest_file_exposure() {
        let source = include_str!("../../../fixtures/positive/fxmanifest.lua");
        let ast = parse_source(source).expect("fixture should parse").ast;
        let manifest = ResourceManifest::new(
            PathBuf::from("fixture-resource"),
            PathBuf::from("fixture-resource/fxmanifest.lua"),
            ast,
        );
        let paths = [
            "config/shared.lua",
            "client/main.lua",
            "client/modules/init.lua",
            "locales/en.json",
            "modules/shared/init.lua",
            "server.lua",
            "server/config.lua",
            "server/main.lua",
            "server/modules/init.lua",
            "sv_config.lua",
            "sv_main.lua",
            "web/assets/app.js",
            "web/index.html",
        ];
        let resource = Resource::new(PathBuf::from("fixture-resource"), Vec::new())
            .with_manifests(vec![manifest])
            .with_file_index(
                paths
                    .into_iter()
                    .map(|path| {
                        ResourceFile::new(
                            PathBuf::from("fixture-resource").join(path),
                            path.to_owned(),
                            0,
                        )
                    })
                    .collect(),
            );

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

    #[test]
    fn expands_globs_and_client_or_shared_packfile_entries() {
        let findings = analyze_manifest_source(
            "server_scripts { 'server/*.lua' }\nclient_script 'server/main.lua'\nshared_script 'server/config.lua'\nfiles { 'server/extra.lua' }",
            ["server/main.lua", "server/config.lua", "server/extra.lua"],
        );

        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.severity == Severity::High)
                .count(),
            3
        );
    }

    #[test]
    fn reports_unresolved_manifest_entries_instead_of_ignoring_them() {
        let findings = analyze_manifest_source("files(make_path())", []);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].message.contains("could not be resolved"));
    }

    #[test]
    fn resolves_constant_concatenation_for_manifest_paths() {
        let findings = analyze_manifest_source(
            "server_script ('server/' .. 'main.lua')\nfiles ('server/' .. 'main.lua')",
            ["server/main.lua"],
        );

        assert!(
            findings
                .iter()
                .any(|finding| finding.severity == Severity::High)
        );
    }

    #[test]
    fn server_only_resources_do_not_report_client_exposure() {
        let findings = analyze_manifest_source(
            "server_only 'yes'\nserver_script 'server/main.lua'\nfiles 'server/main.lua'",
            ["server/main.lua"],
        );

        assert!(findings.is_empty());
    }

    #[test]
    fn parses_chained_data_file_directives_as_resource_references() {
        let root = PathBuf::from("fixture-resource");
        let ast = parse_source("data_file 'HANDLING_FILE' 'metas/handling.meta'")
            .expect("fixture should parse")
            .ast;
        let manifest = ResourceManifest::new(root.clone(), root.join("fxmanifest.lua"), ast);

        assert_eq!(manifest.model().data_files.len(), 1);
        assert_eq!(manifest.model().data_files[0].value, "metas/handling.meta");
        assert!(manifest.model().unresolved.is_empty());
    }

    #[test]
    fn identifies_high_confidence_secret_markers_without_returning_the_secret() {
        let secret = "https://discord.com/api/webhooks/123456/token-value";
        let (_, _, kind) = super::find_secret(secret).expect("webhook should be detected");

        assert_eq!(kind, "Discord webhook");
    }

    fn analyze_manifest_source<const N: usize>(
        source: &str,
        paths: [&str; N],
    ) -> Vec<crate::analysis::Finding> {
        let root = PathBuf::from("fixture-resource");
        let ast = parse_source(source).expect("fixture should parse").ast;
        let manifest = ResourceManifest::new(root.clone(), root.join("fxmanifest.lua"), ast);
        let resource = Resource::new(root.clone(), Vec::new())
            .with_manifests(vec![manifest])
            .with_file_index(
                paths
                    .into_iter()
                    .map(|path| ResourceFile::new(root.join(path), path.to_owned(), 0))
                    .collect(),
            );

        InsecureFxmanifestRule.analyze(&resource)
    }
}
