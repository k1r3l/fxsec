use std::collections::HashSet;

use crate::analysis::{
    Finding, Location, ManifestEntry, Resource, ResourceFile, Rule, RuleMetadata, Severity,
    manifest_glob_matches,
};

const RULE_ID: &str = "FXSEC003";
const MAX_SECRET_FILE_BYTES: usize = 1_048_576;

pub struct ClientSecretLeakRule;

impl Rule for ClientSecretLeakRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: RULE_ID,
            slug: "client-secret-leak",
            title: "Credential leaked to FiveM clients",
            description: "Detects Discord webhooks and Fivemanage API credentials only when their file is downloaded by clients.",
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

fn analyze_manifest(
    resource: &Resource,
    manifest: &crate::analysis::ResourceManifest,
) -> Vec<Finding> {
    if manifest.model().server_only {
        return Vec::new();
    }

    let mut entries = Vec::new();
    entries.extend(manifest.model().files.iter());
    entries.extend(manifest.model().client.iter());
    entries.extend(manifest.model().shared.iter());

    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for entry in entries {
        if is_external_path(&entry.value) {
            continue;
        }
        for file in resource.file_index().iter().filter(|file| {
            manifest_glob_matches(&entry.value, file.relative_path())
                && seen.insert(file.relative_path().to_owned())
        }) {
            if file.size() > MAX_SECRET_FILE_BYTES as u64 {
                findings.push(manifest_finding(
                    manifest,
                    entry,
                    Severity::Info,
                    format!(
                        "Client-downloadable file `{}` was not inspected for credential leaks because it exceeds the {MAX_SECRET_FILE_BYTES}-byte limit.",
                        file.relative_path()
                    ),
                ));
                continue;
            }
            let Some(bytes) =
                resource.read_file_limited(file.relative_path(), MAX_SECRET_FILE_BYTES)
            else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            findings.extend(find_file_secrets(file, text));
        }
    }
    findings
}

fn find_file_secrets(file: &ResourceFile, text: &str) -> Vec<Finding> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (column, kind) = detect_secret(line)?;
            Some(Finding {
                rule_id: RULE_ID,
                severity: Severity::Critical,
                message: format!(
                    "{kind} is leaked to FiveM clients through this downloaded file. Move it to server-only configuration and rotate the credential."
                ),
                location: Location {
                    path: file.path().to_path_buf(),
                    line: index + 1,
                    column,
                    end_line: None,
                    end_column: None,
                },
            })
        })
        .collect()
}

fn detect_secret(line: &str) -> Option<(usize, &'static str)> {
    discord_webhook(line)
        .map(|column| (column, "Discord webhook"))
        .or_else(|| fivemanage_credential(line).map(|column| (column, "Fivemanage API credential")))
}

fn discord_webhook(line: &str) -> Option<usize> {
    const PREFIXES: [&str; 2] = [
        "https://discord.com/api/webhooks/",
        "https://discordapp.com/api/webhooks/",
    ];
    for prefix in PREFIXES {
        let Some(column) = line.find(prefix) else {
            continue;
        };
        let remaining = &line[column + prefix.len()..];
        let (id, token) = remaining.split_once('/')?;
        let token = token
            .split(|character: char| {
                character == '\'' || character == '"' || character.is_whitespace()
            })
            .next()
            .unwrap_or_default();
        if id.len() >= 16
            && id.bytes().all(|character| character.is_ascii_digit())
            && token.len() >= 16
            && token.bytes().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, b'-' | b'_' | b'.')
            })
        {
            return Some(column + 1);
        }
    }
    None
}

fn fivemanage_credential(line: &str) -> Option<usize> {
    const KEYS: [&str; 4] = [
        "FIVEMANAGE_MEDIA_API_KEY",
        "FIVEMANAGE_LOGS_API_KEY",
        "FIVEMANAGE_IMAGE_TOKEN",
        "FIVEMANAGE:KEY",
    ];
    let upper = line.to_ascii_uppercase();
    for key in KEYS {
        let Some(column) = upper.find(key) else {
            continue;
        };
        let suffix = &line[column + key.len()..];
        let value = if line[..column]
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("set ")
        {
            suffix.trim()
        } else {
            suffix
                .trim_start()
                .strip_prefix(|character: char| matches!(character, '=' | ':'))?
                .trim()
        };
        let value = value.trim_matches(|character| matches!(character, '\'' | '"'));
        if is_real_fivemanage_value(value) {
            return Some(column + 1);
        }
    }
    None
}

fn is_real_fivemanage_value(value: &str) -> bool {
    let value = value
        .split(|character: char| character == '\'' || character == '"' || character.is_whitespace())
        .next()
        .unwrap_or_default();
    let lower = value.to_ascii_lowercase();
    value.len() >= 12
        && !lower.contains("your_")
        && !lower.contains("replace")
        && !lower.contains("example")
        && !lower.contains("token_here")
        && !value.starts_with("${")
}

fn is_external_path(path: &str) -> bool {
    path.starts_with('@') || path.contains("://")
}

fn manifest_finding(
    manifest: &crate::analysis::ResourceManifest,
    entry: &ManifestEntry,
    severity: Severity,
    message: String,
) -> Finding {
    Finding {
        rule_id: RULE_ID,
        severity,
        message,
        location: Location {
            path: manifest.path().to_path_buf(),
            line: entry.line,
            column: entry.column,
            end_line: Some(entry.end_line),
            end_column: Some(entry.end_column),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        analysis::{RuleRegistry, Severity},
        workspace::run,
    };

    use super::detect_secret;

    #[test]
    fn detects_discord_webhooks_with_valid_identifier_and_token() {
        let result = detect_secret(
            "local webhook = 'https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz'",
        );

        assert_eq!(result, Some((18, "Discord webhook")));
    }

    #[test]
    fn detects_assigned_fivemanage_credentials_but_not_a_convar_lookup() {
        assert_eq!(
            detect_secret("FIVEMANAGE_MEDIA_API_KEY = 'a-real-fivemanage-token'"),
            Some((1, "Fivemanage API credential"))
        );
        assert_eq!(
            detect_secret("GetConvar('FIVEMANAGE_MEDIA_API_KEY', '')"),
            None
        );
    }

    #[test]
    fn reports_credentials_leaked_by_the_positive_fixture_resource() {
        let root = fixture_path("positive/fxsec_secrets_test");
        let report = run(&root, &RuleRegistry::with_default_rules())
            .expect("positive secrets fixture should scan successfully");
        let findings = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == super::RULE_ID)
            .collect::<Vec<_>>();

        assert_eq!(findings.len(), 3);
        assert!(
            findings
                .iter()
                .all(|finding| finding.severity == Severity::Critical)
        );
        assert!(
            findings
                .iter()
                .any(|finding| { finding.location.path.ends_with("client/telemetry.lua") })
        );
        assert!(
            findings
                .iter()
                .any(|finding| { finding.location.path.ends_with("shared/config.lua") })
        );
        assert!(
            findings
                .iter()
                .any(|finding| { finding.location.path.ends_with("web/runtime-config.js") })
        );
        assert!(
            findings
                .iter()
                .all(|finding| !finding.location.path.ends_with("server/config.lua"))
        );
    }

    #[test]
    fn ignores_credentials_in_the_server_only_fixture_resource() {
        let root = fixture_path("negative/fxsec_secrets_server_only");
        let report = run(&root, &RuleRegistry::with_default_rules())
            .expect("server-only secrets fixture should scan successfully");

        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.rule_id != super::RULE_ID)
        );
    }

    fn fixture_path(path: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(path)
    }
}
