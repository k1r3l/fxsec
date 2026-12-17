use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Command,
};

use fxsec::{
    analysis::{
        Finding, Resource, ResourceManifest, Rule, Severity, SourceFile,
        rules::InsecureNetworkEventRule,
    },
    frontend::lua::parse_source,
    workspace::run,
};

const CORPUS: &str = include_str!("../fixtures/positive/test_events.lua");

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/positive/fxsec_events_test")
}

fn case_resource(source: &str, client: bool) -> Resource {
    let root = PathBuf::from("corpus_fixture");
    let path = if client {
        "client/events.lua"
    } else {
        "server/events.lua"
    };
    let directive = if client {
        "client_script"
    } else {
        "server_script"
    };
    let manifest = format!("{directive} '{path}'");
    Resource::new(
        root.clone(),
        vec![SourceFile::new(
            root.join(path),
            parse_source(source).expect("annotated case must parse").ast,
        )],
    )
    .with_manifests(vec![ResourceManifest::new(
        root.clone(),
        root.join("fxmanifest.lua"),
        parse_source(&manifest)
            .expect("test manifest must parse")
            .ast,
    )])
}

fn severity(value: &str) -> Severity {
    match value {
        "INFO" => Severity::Info,
        "LOW" => Severity::Low,
        "MEDIUM" => Severity::Medium,
        "HIGH" => Severity::High,
        "CRITICAL" => Severity::Critical,
        _ => panic!("unknown corpus severity {value}"),
    }
}

/// Whether a case's findings meet its annotated expectation, for a known
/// gap case, which must not meet it yet.
fn case_meets_expectation(
    fields: &HashMap<&str, &str>,
    matching: &[&Finding],
    findings: &[Finding],
) -> bool {
    match fields["expect"] {
        "detect" => {
            let minimum = severity(fields["severity"]);
            matching.iter().any(|finding| finding.severity >= minimum)
        }
        "clean" => {
            matching.is_empty() && (fields.get("strict") != Some(&"yes") || findings.is_empty())
        }
        "ambiguous" => {
            let maximum = severity(fields["max"]);
            matching.iter().all(|finding| finding.severity <= maximum)
        }
        other => panic!("unknown expectation {other}"),
    }
}

#[test]
fn annotated_event_corpus_matches_its_contract() {
    let markers = CORPUS
        .match_indices("-- @case id=")
        .filter(|(offset, _)| *offset == 0 || CORPUS.as_bytes()[offset - 1] == b'\n')
        .map(|(offset, _)| offset)
        .collect::<Vec<_>>();
    assert_eq!(markers.len(), 215, "all annotated cases must be exercised");

    for (index, start) in markers.iter().copied().enumerate() {
        let end = markers.get(index + 1).copied().unwrap_or(CORPUS.len());
        let case = &CORPUS[start..end];
        let header = case.lines().next().expect("case header");
        let fields = header
            .split_whitespace()
            .filter_map(|token| token.split_once('='))
            .collect::<HashMap<_, _>>();
        let id = fields["id"];
        let category = format!("[{}]", fields["rule"]);
        let client = matches!(id, "E8.03" | "E8.04");
        let resource = case_resource(case, client);
        let findings = InsecureNetworkEventRule.analyze(&resource);
        let matching = findings
            .iter()
            .filter(|finding| finding.message.contains(&category))
            .collect::<Vec<_>>();
        if let Some(gap) = fields.get("gap") {
            assert!(
                !case_meets_expectation(&fields, &matching, &findings),
                "{id} now meets its expectation, so gap {gap} is closed: remove its gap= tag"
            );
            continue;
        }
        match fields["expect"] {
            "detect" => {
                let minimum = severity(fields["severity"]);
                assert!(
                    matching.iter().any(|finding| finding.severity >= minimum),
                    "{id} needs {category} at {minimum:?}; got {findings:?}"
                );
            }
            "clean" => {
                assert!(
                    matching.is_empty(),
                    "{id} has an unexpected {category}: {findings:?}"
                );
                if fields.get("strict") == Some(&"yes") {
                    assert!(
                        findings.is_empty(),
                        "{id} must have no findings: {findings:?}"
                    );
                }
            }
            "ambiguous" => {
                let maximum = severity(fields["max"]);
                assert!(
                    matching.iter().all(|finding| finding.severity <= maximum),
                    "{id} exceeds {maximum:?}: {findings:?}"
                );
            }
            other => panic!("unknown expectation {other} for {id}"),
        }
        assert!(
            findings.iter().all(|finding| {
                finding.rule_id == "FXSEC004"
                    && finding.location.line > 0
                    && finding.location.column > 0
            }),
            "{id} has an invalid finding location: {findings:?}"
        );
    }
}

#[test]
fn manifest_fixture_separates_server_shared_and_client_handlers() {
    let root = fixture_root();
    let rules = fxsec::analysis::RuleRegistry::with_default_rules();
    let report = run(&root, &rules).expect("fixture scan");
    assert!(report.parse_errors.is_empty(), "{:?}", report.parse_errors);
    assert_eq!(report.resources_scanned, 1);
    let findings = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "FXSEC004")
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 8, "{findings:?}");
    assert!(findings.iter().all(|finding| {
        finding.severity == Severity::Critical && finding.message.contains("[client-value-to-sink]")
    }));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.location.path.ends_with("shared/events.lua"))
            .count(),
        1
    );
    assert!(
        findings
            .iter()
            .all(|finding| !finding.location.path.ends_with("client/events.lua"))
    );
}

#[test]
fn fxsec004_cli_outputs_include_category_severity_and_sink_location() {
    let root = fixture_root();
    let binary = env!("CARGO_BIN_EXE_fxsec");
    for format in ["text", "json", "sarif"] {
        let output = Command::new(binary)
            .args([
                "scan",
                root.to_str().expect("UTF-8 fixture path"),
                "--format",
                format,
                "--color",
                "never",
            ])
            .output()
            .expect("run fxsec CLI");
        assert!(
            output.status.success(),
            "{format}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 CLI output");
        match format {
            "text" => {
                assert!(stdout.contains("[FXSEC004]"));
                assert!(stdout.contains("[client-value-to-sink]"));
                assert!(stdout.contains("events.lua:2:"));
            }
            "json" => {
                let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                let findings = document["findings"].as_array().unwrap();
                assert!(findings.iter().any(|finding| {
                    finding["rule_id"] == "FXSEC004"
                        && finding["severity"] == "critical"
                        && finding["message"]
                            .as_str()
                            .unwrap()
                            .contains("[client-value-to-sink]")
                        && finding["location"]["line"].as_u64().unwrap() > 0
                        && finding["location"]["column"].as_u64().unwrap() > 0
                }));
            }
            "sarif" => {
                let document: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                let results = document["runs"][0]["results"].as_array().unwrap();
                assert!(results.iter().any(|finding| {
                    finding["ruleId"] == "FXSEC004"
                        && finding["level"] == "error"
                        && finding["message"]["text"]
                            .as_str()
                            .unwrap()
                            .contains("[client-value-to-sink]")
                        && finding["locations"][0]["physicalLocation"]["region"]["startLine"]
                            .as_u64()
                            .unwrap()
                            > 0
                }));
            }
            _ => unreachable!(),
        }
    }
}
