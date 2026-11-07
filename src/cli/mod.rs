use std::path::PathBuf;

use anstream::ColorChoice;
use anstyle::{AnsiColor, Style};
use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::{
    analysis::{RuleMetadata, RuleRegistry, Severity},
    policy::Policy,
    workspace::{ScanLimits, ScanReport, run_with_policy},
};

const DEFAULT_MAX_PARSE_DIAGNOSTICS: usize = 3;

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
        #[arg(
            long,
            help = "Version 2 JSON policy object or file; repeat to combine policies"
        )]
        policy: Vec<String>,
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
        #[arg(long, value_enum, default_value_t = ColorArg::Auto)]
        color: ColorArg,
        #[arg(long, default_value_t = DEFAULT_MAX_PARSE_DIAGNOSTICS)]
        max_parse_errors: usize,
        #[arg(
            long,
            default_value = "1MiB",
            value_parser = parse_byte_size,
            help = "Maximum Lua source size per file (for example: 1MiB, 500MB)"
        )]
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

#[derive(Clone, Copy, ValueEnum)]
enum ColorArg {
    Auto,
    Always,
    Never,
}

impl From<ColorArg> for ColorChoice {
    fn from(value: ColorArg) -> Self {
        match value {
            ColorArg::Auto => Self::Auto,
            ColorArg::Always => Self::Always,
            ColorArg::Never => Self::Never,
        }
    }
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

fn parse_byte_size(value: &str) -> std::result::Result<usize, String> {
    let normalized = value
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect::<String>();
    let number_end = normalized
        .find(|character: char| character.is_ascii_alphabetic())
        .unwrap_or(normalized.len());
    let (number, unit) = normalized.split_at(number_end);
    let amount = number
        .parse::<u128>()
        .map_err(|_| format!("`{value}` is not a valid byte size"))?;
    let multiplier = match unit.to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "KIB" => 1024,
        "MIB" => 1024 * 1024,
        "GIB" => 1024 * 1024 * 1024,
        _ => {
            return Err(format!(
                "`{value}` has an unsupported size unit; use B, KB, MB, GB, KiB, MiB, or GiB"
            ));
        }
    };
    amount
        .checked_mul(multiplier)
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(|| format!("`{value}` exceeds the supported byte-size range"))
}

pub fn run_cli() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Rules => {
            let rules = RuleRegistry::with_default_rules();
            println!("{}", format_rules(rules.metadata()));
        }
        Command::Scan {
            path,
            policy,
            format,
            fail_on,
            color,
            max_parse_errors,
            max_file_bytes,
            max_delimiter_nesting,
            max_concat_operators,
        } => {
            let policy = Policy::from_arguments(&policy)?;
            let rules = RuleRegistry::with_policy(policy.clone());
            if matches!(format, Format::Text) {
                ColorChoice::from(color).write_global();
            }
            let limits = ScanLimits {
                max_file_bytes,
                max_delimiter_nesting,
                max_concat_operators,
            };
            let report = run_with_policy(&path, &rules, limits, policy.scan())?;
            print_report(&report, &rules, format, max_parse_errors)?;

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

fn format_rules(rules: impl IntoIterator<Item = RuleMetadata>) -> String {
    rules
        .into_iter()
        .map(|rule| {
            format!(
                "{}  {}\n  {}\n  {}\n  Severity: {}",
                rule.id, rule.slug, rule.title, rule.description, rule.severity
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn print_report(
    report: &ScanReport,
    rules: &RuleRegistry,
    format: Format,
    max_parse_errors: usize,
) -> Result<()> {
    match format {
        Format::Text => {
            for finding in &report.findings {
                let severity = severity_style(finding.severity);
                let dim = Style::new().dimmed();
                anstream::println!(
                    "{}:{}:{}: {severity}{}{severity:#} {dim}[{}]{dim:#} {}",
                    finding.location.path.display(),
                    finding.location.line,
                    finding.location.column,
                    finding.severity.as_str(),
                    finding.rule_id,
                    finding.message
                );
            }
            for file_error in &report.parse_errors {
                for error in file_error.errors.iter().take(max_parse_errors) {
                    anstream::eprintln!("{}", compact_parse_error(&file_error.path, error));
                }
                let hidden = file_error.errors.len().saturating_sub(max_parse_errors);
                if hidden > 0 {
                    anstream::eprintln!(
                        "{}: {hidden} additional parser diagnostic(s) hidden; use --max-parse-errors {} to show them",
                        file_error.path.display(),
                        file_error.errors.len(),
                    );
                }
            }
            for directory in &report.excluded_directories {
                anstream::eprintln!("excluded directory: {}", directory.display());
            }
            anstream::eprintln!(
                "{} resource(s); {}/{} files parsed; {} finding(s) [{}]; {} file(s) not analyzed; {} excluded directory(s)",
                report.resources_scanned,
                report.files_parsed,
                report.files_scanned,
                report.findings.len(),
                severity_summary(report),
                report.parse_errors.len(),
                report.excluded_directories.len(),
            );
        }
        Format::Json => println!("{}", report_as_json(report)),
        Format::Sarif => println!("{}", report_as_sarif(report, rules)),
    }
    Ok(())
}

fn compact_parse_error(path: &std::path::Path, error: &str) -> String {
    let first_line = error.lines().next().unwrap_or(error);
    if has_location_prefix(first_line) {
        format!("{}:{first_line}", path.display())
    } else {
        format!("{}: {first_line}", path.display())
    }
}

fn has_location_prefix(message: &str) -> bool {
    let mut fields = message.splitn(3, ':');
    fields
        .next()
        .and_then(|line| line.parse::<usize>().ok())
        .zip(
            fields
                .next()
                .and_then(|column| column.parse::<usize>().ok()),
        )
        .is_some()
}

fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Critical => Style::new()
            .bold()
            .fg_color(Some(AnsiColor::BrightRed.into())),
        Severity::High => Style::new().bold().fg_color(Some(AnsiColor::Red.into())),
        Severity::Medium => Style::new().bold().fg_color(Some(AnsiColor::Yellow.into())),
        Severity::Low => Style::new().fg_color(Some(AnsiColor::Cyan.into())),
        Severity::Info => Style::new().fg_color(Some(AnsiColor::BrightBlack.into())),
    }
}

fn severity_summary(report: &ScanReport) -> String {
    [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .into_iter()
    .map(|severity| {
        let count = report
            .findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count();
        let style = severity_style(severity);
        format!("{style}{count} {}{style:#}", severity.as_str())
    })
    .collect::<Vec<_>>()
    .join(", ")
}

fn report_as_json(report: &ScanReport) -> String {
    let findings = report
        .findings
        .iter()
        .map(|finding| {
            format!(
                r#"{{"rule_id":{},"severity":{},"message":{},"location":{{"path":{},"line":{},"column":{},"end_line":{},"end_column":{}}}}}"#,
                json_string(finding.rule_id),
                json_string(finding.severity.as_str()),
                json_string(&finding.message),
                json_string(&finding.location.path.to_string_lossy()),
                finding.location.line,
                finding.location.column,
                json_optional_usize(finding.location.end_line),
                json_optional_usize(finding.location.end_column),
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
        r#"{{"resources_scanned":{},"files_scanned":{},"files_parsed":{},"parse_errors":[{}],"findings":[{}],"excluded_directories":[{}]}}"#,
        report.resources_scanned,
        report.files_scanned,
        report.files_parsed,
        parse_errors,
        findings,
        report
            .excluded_directories
            .iter()
            .map(|path| json_string(&path.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn report_as_sarif(report: &ScanReport, rules: &RuleRegistry) -> String {
    let results = report
        .findings
        .iter()
        .map(|finding| {
            let region = match (finding.location.end_line, finding.location.end_column) {
                (Some(end_line), Some(end_column)) => format!(
                    r#""startLine":{},"startColumn":{},"endLine":{},"endColumn":{}"#,
                    finding.location.line, finding.location.column, end_line, end_column
                ),
                _ => format!(
                    r#""startLine":{},"startColumn":{}"#,
                    finding.location.line, finding.location.column
                ),
            };
            format!(
                r#"{{"ruleId":{},"level":{},"message":{{"text":{}}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":{}}},"region":{{{}}}}}}}]}}"#,
                json_string(finding.rule_id),
                json_string(sarif_level(finding.severity)),
                json_string(&finding.message),
                json_string(&finding.location.path.to_string_lossy().replace('\\', "/")),
                region,
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let rule_definitions = rules
        .metadata()
        .map(|rule| {
            format!(
                r#"{{"id":{},"name":{},"shortDescription":{{"text":{}}},"fullDescription":{{"text":{}}}}}"#,
                json_string(rule.id),
                json_string(rule.slug),
                json_string(rule.title),
                json_string(rule.description),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let excluded_directories = report
        .excluded_directories
        .iter()
        .map(|path| json_string(&path.to_string_lossy().replace('\\', "/")))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"fxsec","rules":[{}]}}}},"results":[{}],"properties":{{"excludedDirectories":[{}]}}}}]}}"#,
        rule_definitions, results, excluded_directories
    )
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Info | Severity::Low => "note",
        Severity::Medium => "warning",
        Severity::High | Severity::Critical => "error",
    }
}

fn json_optional_usize(value: Option<usize>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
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
    use std::path::PathBuf;

    use clap::Parser;

    use crate::analysis::Severity;
    use crate::workspace::ScanReport;

    use super::{Cli, Command, format_rules, parse_byte_size, report_as_sarif, sarif_level};
    use crate::analysis::RuleRegistry;

    #[test]
    fn maps_fxsec_severities_to_sarif_levels() {
        assert_eq!(sarif_level(Severity::Info), "note");
        assert_eq!(sarif_level(Severity::Medium), "warning");
        assert_eq!(sarif_level(Severity::Critical), "error");
    }

    #[test]
    fn sarif_reports_excluded_directories_as_coverage_metadata() {
        let report = ScanReport {
            resources_scanned: 0,
            files_scanned: 0,
            files_parsed: 0,
            parse_errors: Vec::new(),
            findings: Vec::new(),
            excluded_directories: vec![PathBuf::from("resources/vendor/cache")],
        };
        let sarif: serde_json::Value = serde_json::from_str(&report_as_sarif(
            &report,
            &RuleRegistry::with_default_rules(),
        ))
        .expect("valid SARIF JSON");
        assert_eq!(
            sarif["runs"][0]["properties"]["excludedDirectories"][0],
            "resources/vendor/cache"
        );
    }

    #[test]
    fn parses_human_readable_byte_sizes() {
        assert_eq!(parse_byte_size("1mb"), Ok(1_000_000));
        assert_eq!(parse_byte_size("1MiB"), Ok(1024 * 1024));
        assert_eq!(parse_byte_size("500 MiB"), Ok(500 * 1024 * 1024));
        assert!(parse_byte_size("1tb").is_err());
    }

    #[test]
    fn scan_accepts_a_cooldown_policy_path() {
        let cli = Cli::try_parse_from(["fxsec", "scan", "resources", "--policy", "ci/policy.json"])
            .unwrap();
        let Command::Scan { policy, .. } = cli.command else {
            panic!("expected scan command");
        };
        assert_eq!(policy, vec!["ci/policy.json"]);
    }

    #[test]
    fn scan_accepts_inline_cooldown_policy_json() {
        let json = r#"{"version":1,"cooldowns":[]}"#;
        let cli = Cli::try_parse_from(["fxsec", "scan", "resources", "--policy", json]).unwrap();
        let Command::Scan { policy, .. } = cli.command else {
            panic!("expected scan command");
        };
        assert_eq!(policy, vec![json]);
    }

    #[test]
    fn scan_accepts_combined_or_split_policy_files() {
        let combined = Cli::try_parse_from(["fxsec", "scan", "resources", "--policy", "all.json"])
            .expect("combined policy");
        let Command::Scan { policy, .. } = combined.command else {
            panic!("expected scan")
        };
        assert_eq!(policy, vec!["all.json"]);

        let split = Cli::try_parse_from([
            "fxsec",
            "scan",
            "resources",
            "--policy",
            "qbox.json",
            "--policy",
            "script.json",
            "--policy",
            "excludes.json",
        ])
        .expect("split policies");
        let Command::Scan { policy, .. } = split.command else {
            panic!("expected scan")
        };
        assert_eq!(policy, vec!["qbox.json", "script.json", "excludes.json"]);
    }

    #[test]
    fn lists_rule_metadata_with_context() {
        let output = format_rules(RuleRegistry::with_default_rules().metadata());

        assert_eq!(
            output,
            "FXSEC001  dynamic-code-execution\n  Dynamic Lua code execution\n  Detects dynamic Lua compilation and operating-system command execution through load, loadstring, dofile, os.execute, io.popen, aliases, protected calls, and global environment lookups.\n  Severity: low-critical\n\nFXSEC002  insecure-fxmanifest-exposure\n  Server-side file exposed through fxmanifest\n  Detects server-side files exposed through client-downloadable fxmanifest entries.\n  Severity: info-high\n\nFXSEC003  client-secret-leak\n  Credential leaked to FiveM clients\n  Detects Discord webhooks and Fivemanage API credentials only when their file is downloaded by clients.\n  Severity: info-critical\n\nFXSEC004  network-event-authorization\n  Insecure network event authorization\n  Models server-reachable FiveM event and callback handlers before evaluating client-controlled data and authorization guards.\n  Severity: info-critical"
        );
    }
}
