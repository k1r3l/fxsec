use std::{
    cell::RefCell,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Result, bail};
use walkdir::WalkDir;

use crate::{
    analysis::{
        Finding, Resource, ResourceFile, ResourceManifest, RuleRegistry, SourceFile, Workspace,
    },
    frontend::lua::parse_source_with_limits,
    policy::ScanPolicy,
    scan_limits::ScanLimits,
};

#[derive(Debug)]
pub struct FileError {
    pub path: PathBuf,
    pub errors: Vec<String>,
}

#[derive(Debug)]
pub struct ScanReport {
    pub resources_scanned: usize,
    pub files_scanned: usize,
    pub files_parsed: usize,
    pub parse_errors: Vec<FileError>,
    pub findings: Vec<Finding>,
    pub excluded_directories: Vec<PathBuf>,
}

impl ScanReport {
    pub fn has_findings_at_or_above(&self, severity: crate::analysis::Severity) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity >= severity)
    }
}

pub fn run(root: &Path, rules: &RuleRegistry) -> Result<ScanReport> {
    run_with_limits(root, rules, ScanLimits::default())
}

pub fn run_with_limits(
    root: &Path,
    rules: &RuleRegistry,
    limits: ScanLimits,
) -> Result<ScanReport> {
    run_with_policy(root, rules, limits, &ScanPolicy::default())
}

pub fn run_with_policy(
    root: &Path,
    rules: &RuleRegistry,
    limits: ScanLimits,
    scan_policy: &ScanPolicy,
) -> Result<ScanReport> {
    if !root.exists() {
        bail!("Path does not exist: {}", root.display());
    }

    let mut report = ScanReport {
        resources_scanned: 0,
        files_scanned: 0,
        files_parsed: 0,
        parse_errors: Vec::new(),
        findings: Vec::new(),
        excluded_directories: Vec::new(),
    };
    let is_included = |path: &Path| !scan_policy.is_excluded(root, path);
    let resource_roots = discover_resource_roots(root, &is_included);
    report.resources_scanned = resource_roots.len();
    let mut parts = resource_roots
        .iter()
        .map(|_| ResourceParts::default())
        .collect::<Vec<_>>();
    let mut orphan_files = Vec::new();

    let excluded_directories = RefCell::new(Vec::new());
    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| {
            let included = is_included(entry.path());
            if !included && entry.file_type().is_dir() {
                excluded_directories
                    .borrow_mut()
                    .push(entry.path().to_path_buf());
            }
            included
        })
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file());

    for entry in walker {
        let path = entry.path();
        let owner = resource_roots
            .iter()
            .position(|resource_root| path.starts_with(resource_root));
        let metadata = entry.metadata()?;
        if let Some(index) = owner {
            let relative_path = path
                .strip_prefix(&resource_roots[index])
                .expect("resource owner is a path prefix")
                .to_string_lossy()
                .replace('\\', "/");
            parts[index].file_index.push(ResourceFile::new(
                path.to_path_buf(),
                relative_path,
                metadata.len(),
            ));
        }

        if path.extension().and_then(|extension| extension.to_str()) != Some("lua") {
            continue;
        }
        report.files_scanned += 1;
        if metadata.len() > limits.max_file_bytes as u64 {
            report.parse_errors.push(FileError {
                path: path.to_path_buf(),
                errors: vec![format!(
                    "not analyzed (limit): source exceeds the {}-byte file-size limit",
                    limits.max_file_bytes
                )],
            });
            continue;
        }

        let source = fs::read_to_string(path)?;
        match parse_source_with_limits(&source, limits) {
            Ok(parsed) => {
                report.files_parsed += 1;
                if let Some(index) = owner {
                    if is_resource_manifest(path) {
                        parts[index].manifest = Some(ResourceManifest::new(
                            resource_roots[index].clone(),
                            path.to_path_buf(),
                            parsed.ast.clone(),
                        ));
                    }
                    parts[index]
                        .files
                        .push(SourceFile::new(path.to_path_buf(), parsed.ast));
                } else {
                    orphan_files.push(SourceFile::new(path.to_path_buf(), parsed.ast));
                }
            }
            Err(errors) => report.parse_errors.push(FileError {
                path: path.to_path_buf(),
                errors: errors
                    .into_iter()
                    .map(|error| format!("{}:{}: {}", error.line, error.column, error.message))
                    .collect(),
            }),
        }
    }
    report.excluded_directories = excluded_directories.into_inner();

    let mut resources = resource_roots
        .into_iter()
        .zip(parts)
        .map(|(resource_root, parts)| {
            Resource::new(resource_root, parts.files)
                .with_manifests(parts.manifest.into_iter().collect())
                .with_file_index(parts.file_index)
        })
        .collect::<Vec<_>>();
    if !orphan_files.is_empty() {
        resources.push(Resource::new(root.to_path_buf(), orphan_files));
    }

    let workspace = Workspace::new(root.to_path_buf(), resources);
    report.findings.extend(rules.analyze(&workspace));

    sort_findings(&mut report.findings);
    Ok(report)
}

/// What the scan collects for one resource while it walks the scan root.
#[derive(Default)]
struct ResourceParts {
    files: Vec<SourceFile>,
    file_index: Vec<ResourceFile>,
    manifest: Option<ResourceManifest>,
}

/// The directories that hold a resource manifest, deepest first, so a file
/// belongs to the innermost resource that contains it.
fn discover_resource_roots(root: &Path, is_included: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut resource_roots = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| is_included(entry.path()))
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file() && is_resource_manifest(entry.path()))
        .filter_map(|entry| entry.path().parent().map(Path::to_path_buf))
        .collect::<Vec<_>>();
    resource_roots.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    resource_roots.dedup();
    resource_roots
}

/// Orders findings by file, position, and rule, so reports are stable.
fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|left, right| {
        left.location
            .path
            .cmp(&right.location.path)
            .then(left.location.line.cmp(&right.location.line))
            .then(left.location.column.cmp(&right.location.column))
            .then(left.rule_id.cmp(right.rule_id))
    });
}

fn is_resource_manifest(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("fxmanifest.lua" | "__resource.lua")
    )
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::Path,
        sync::atomic::{AtomicU64, Ordering},
    };

    use crate::{analysis::RuleRegistry, policy::Policy, scan_limits::ScanLimits};

    use super::{is_resource_manifest, run_with_policy};

    static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn recognizes_current_and_legacy_resource_manifests() {
        assert!(is_resource_manifest(Path::new("fxmanifest.lua")));
        assert!(is_resource_manifest(Path::new("__resource.lua")));
        assert!(!is_resource_manifest(Path::new("manifest.lua")));
    }

    #[test]
    fn target_is_a_resource_unless_its_exact_relative_path_is_excluded() {
        let root = std::env::temp_dir().join(format!(
            "fxsec-scan-policy-{}-{}",
            std::process::id(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        for resource in ["target", "vendor/target"] {
            let directory = root.join(resource);
            fs::create_dir_all(&directory).expect("create test resource");
            fs::write(
                directory.join("fxmanifest.lua"),
                "server_script 'server.lua'",
            )
            .expect("write manifest");
            fs::write(
                directory.join("server.lua"),
                "RegisterNetEvent('test', function(amount) exports.qbx_core:AddMoney(source, 'cash', amount) end)",
            )
            .expect("write server source");
        }
        let rules = RuleRegistry::with_default_rules();
        let default = run_with_policy(
            &root,
            &rules,
            ScanLimits::default(),
            Policy::default().scan(),
        )
        .expect("default scan");
        assert_eq!(default.resources_scanned, 2);
        assert_eq!(
            default
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "FXSEC004")
                .count(),
            2
        );

        let policy =
            Policy::parse(r#"{"version":2,"scan":{"exclude_directories":["vendor/target"]}}"#)
                .expect("scan policy");
        let excluded = run_with_policy(&root, &rules, ScanLimits::default(), policy.scan())
            .expect("scan with exclusion");
        assert_eq!(excluded.resources_scanned, 1);
        assert_eq!(
            excluded
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "FXSEC004")
                .count(),
            1
        );
        assert_eq!(
            excluded.excluded_directories,
            vec![root.join("vendor/target")]
        );
        fs::remove_dir_all(&root).expect("remove test resources");
    }
}
