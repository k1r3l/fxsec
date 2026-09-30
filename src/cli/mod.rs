use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::{
    analysis::{RuleRegistry, Severity},
    workspace::{ScanLimits, ScanReport, run_with_limits},
};

#[derive(Parser)]
#[command(
    name = "fxsec",
    version,
    about = "Static Analysis Security Engine for CfxLua Resources"
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Scan {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
        #[arg(long, default_value_t = ScanLimits::DEFAULT_MAX_FILE_BYTES)]
        max_file_bytes: usize,
        #[arg(long, default_value_t = ScanLimits::DEFAULT_MAX_DELIMITER_NESTING)]
        max_delimiter_nesting: usize,
        #[arg(long, default_value_t = ScanLimits::DEFAULT_MAX_CONCAT_OPERATORS)]
        max_concat_operators: usize,
    },
    Rules,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Info => Self::Info,
            SeverityArg::Low => Self::Low,
            SeverityArg::Medium => Self::Medium,
            SeverityArg::High => Self::High,
            SeverityArg::Critical => Self::Critical,
        }
    }
}

pub fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    let rules = RuleRegistry::with_default_rules();

    match cli.command {
        Command::Rules => {
            for id in rules.ids() {
                println!("{id}");
            }
        }
        Command::Scan {
            path,
            format,
            fail_on,
            max_file_bytes,
            max_delimiter_nesting,
            max_concat_operators,
        } => {
            let limits = ScanLimits {
                max_file_bytes,
                max_delimiter_nesting,
                max_concat_operators,
            };
            let report = run_with_limits(&path, &rules, limits)?;
            print_report(&report, &rules, format)?;

            if !report.parse_errors.is_empty() {
                std::process::exit(2);
            }
            if fail_on.is_some_and(|threshold| report.has_findings_at_or_above(threshold.into())) {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

fn print_report(report: &ScanReport, rules: &RuleRegistry, format: Format) -> Result<()> {
    match format {
        Format::Text => {
            for finding in &report.findings {
                println!(
                    "{}:{}:{}: {} [{}] {}",
                    finding.location.path.display(),
                    finding.location.line,
                    finding.location.column,
                    finding.severity.as_str(),
                    finding.rule_id,
                    finding.message
                );
            }
            for file_error in &report.parse_errors {
                for error in &file_error.errors {
                    eprintln!("{}: {error}", file_error.path.display());
                }
            }
            println!(
                "{}/{} files; {} finding(s)",
                report.files_parsed,
                report.files_scanned,
                report.findings.len()
            );
        }
        Format::Json => println!("{}", report_as_json(report)),
        Format::Sarif => println!("{}", report_as_sarif(report, rules)),
    }
    Ok(())
}

fn report_as_json(report: &ScanReport) -> String {
    let findings = report
        .findings
        .iter()
        .map(|finding| {
            format!(
                r#"{{"rule_id":{},"severity":{},"message":{},"location":{{"path":{},"line":{},"column":{}}}}}"#,
                json_string(finding.rule_id),
                json_string(finding.severity.as_str()),
                json_string(&finding.message),
                json_string(&finding.location.path.to_string_lossy()),
                finding.location.line,
                finding.location.column,
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let parse_errors = report
        .parse_errors
        .iter()
        .map(|error| {
            let messages = error
                .errors
                .iter()
                .map(|message| json_string(message))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"path\":{},\"errors\":[{messages}]}}",
                json_string(&error.path.to_string_lossy())
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"files_scanned":{},"files_parsed":{},"parse_errors":[{}],"findings":[{}]}}"#,
        report.files_scanned, report.files_parsed, parse_errors, findings
    )
}

fn report_as_sarif(report: &ScanReport, rules: &RuleRegistry) -> String {
    let results = report
        .findings
        .iter()
        .map(|finding| {
            format!(
                r#"{{"ruleId":{},"level":{},"message":{{"text":{}}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":{}}},"region":{{"startLine":{},"startColumn":{}}}}}}}]}}"#,
                json_string(finding.rule_id),
                json_string(sarif_level(finding.severity)),
                json_string(&finding.message),
                json_string(&finding.location.path.to_string_lossy().replace('\\', "/")),
                finding.location.line,
                finding.location.column,
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let rule_definitions = rules
        .metadata()
        .map(|rule| {
            format!(
                r#"{{"id":{},"name":{},"shortDescription":{{"text":{}}}}}"#,
                json_string(rule.id),
                json_string(rule.slug),
                json_string(rule.title),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"fxsec","rules":[{}]}}}},"results":[{}]}}]}}"#,
        rule_definitions, results
    )
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Info | Severity::Low => "note",
        Severity::Medium => "warning",
        Severity::High | Severity::Critical => "error",
    }
}

fn json_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_control() => {
                use std::fmt::Write;
                let _ = write!(escaped, "\\u{:04x}", character as u32);
            }
            character => escaped.push(character),
        }
    }
    escaped.push('"');
    escaped
}

#[cfg(test)]
mod tests {
    use crate::analysis::Severity;

    use super::sarif_level;

    #[test]
    fn maps_fxsec_severities_to_sarif_levels() {
        assert_eq!(sarif_level(Severity::Info), "note");
        assert_eq!(sarif_level(Severity::Medium), "warning");
        assert_eq!(sarif_level(Severity::Critical), "error");
    }
}
