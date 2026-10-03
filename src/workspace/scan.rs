use std::{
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
    if !root.exists() {
        bail!("Path does not exist: {}", root.display());
    }

    let mut report = ScanReport {
        resources_scanned: 0,
        files_scanned: 0,
        files_parsed: 0,
        parse_errors: Vec::new(),
        findings: Vec::new(),
    };
    let resource_roots = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| !is_ignored_directory(entry.path()))
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file() && is_resource_manifest(entry.path()))
        .filter_map(|entry| entry.path().parent().map(Path::to_path_buf))
        .collect::<Vec<_>>();

    let mut resource_roots = resource_roots;
    resource_roots.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    resource_roots.dedup();
    report.resources_scanned = resource_roots.len();

    let mut resource_files = (0..resource_roots.len())
        .map(|_| Vec::new())
        .collect::<Vec<_>>();
    let mut file_indexes = (0..resource_roots.len())
        .map(|_| Vec::new())
        .collect::<Vec<_>>();
    let mut manifests = (0..resource_roots.len()).map(|_| None).collect::<Vec<_>>();
    let mut orphan_files = Vec::new();

    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| !is_ignored_directory(entry.path()))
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
            file_indexes[index].push(ResourceFile::new(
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
                        manifests[index] = Some(ResourceManifest::new(
                            resource_roots[index].clone(),
                            path.to_path_buf(),
                            parsed.ast.clone(),
                        ));
                    }
                    resource_files[index].push(SourceFile::new(path.to_path_buf(), parsed.ast));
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

    let mut resources = resource_roots
        .into_iter()
        .enumerate()
        .map(|(index, resource_root)| {
            Resource::new(resource_root, std::mem::take(&mut resource_files[index]))
                .with_manifests(manifests[index].take().into_iter().collect())
                .with_file_index(std::mem::take(&mut file_indexes[index]))
        })
        .collect::<Vec<_>>();
    if !orphan_files.is_empty() {
        resources.push(Resource::new(root.to_path_buf(), orphan_files));
    }

    let workspace = Workspace::new(root.to_path_buf(), resources);
    report.findings.extend(rules.analyze(&workspace));

    report.findings.sort_by(|left, right| {
        left.location
            .path
            .cmp(&right.location.path)
            .then(left.location.line.cmp(&right.location.line))
            .then(left.location.column.cmp(&right.location.column))
            .then(left.rule_id.cmp(right.rule_id))
    });
    Ok(report)
}

fn is_ignored_directory(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some(".git" | "node_modules" | "target")
    )
}

fn is_resource_manifest(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("fxmanifest.lua" | "__resource.lua")
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::is_resource_manifest;

    #[test]
    fn recognizes_current_and_legacy_resource_manifests() {
        assert!(is_resource_manifest(Path::new("fxmanifest.lua")));
        assert!(is_resource_manifest(Path::new("__resource.lua")));
        assert!(!is_resource_manifest(Path::new("manifest.lua")));
    }
}
