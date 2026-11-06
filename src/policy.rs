use std::{
    collections::HashSet,
    fs,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

const POLICY_VERSION: u32 = 2;
const MAX_COOLDOWNS: usize = 128;
const MAX_EXCLUSIONS: usize = 128;

#[derive(Clone, Debug, Default)]
pub struct Policy {
    scan: ScanPolicy,
    cooldowns: Vec<CooldownSpec>,
}

#[derive(Clone, Debug)]
pub struct ScanPolicy {
    excluded_directories: Vec<PathBuf>,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            excluded_directories: vec![PathBuf::from(".git")],
        }
    }
}

impl ScanPolicy {
    pub fn is_excluded(&self, root: &Path, path: &Path) -> bool {
        path.strip_prefix(root).ok().is_some_and(|relative| {
            self.excluded_directories
                .iter()
                .any(|excluded| relative == excluded)
        })
    }

    pub fn excluded_directories(&self) -> &[PathBuf] {
        &self.excluded_directories
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CooldownSpec {
    pub resource: String,
    pub check: String,
    pub arm: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    version: u32,
    #[serde(default)]
    scan: ScanDocument,
    #[serde(default)]
    cooldowns: Vec<CooldownSpec>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanDocument {
    #[serde(default)]
    exclude_directories: Vec<String>,
}

impl Policy {
    pub fn from_arguments(values: &[String]) -> Result<Self> {
        let mut policy = Self::default();
        for value in values {
            let document = if value.trim_start().starts_with('{') {
                Self::parse_document(value)
                    .context("invalid inline policy; check shell quoting or use a JSON file")?
            } else {
                let path = Path::new(value);
                let contents = fs::read_to_string(path)
                    .with_context(|| format!("failed to read policy `{}`", path.display()))?;
                Self::parse_document(&contents)
                    .with_context(|| format!("invalid policy `{}`", path.display()))?
            };
            policy.merge(document)?;
        }
        Ok(policy)
    }

    pub fn parse(contents: &str) -> Result<Self> {
        let mut policy = Self::default();
        policy.merge(Self::parse_document(contents)?)?;
        Ok(policy)
    }

    fn parse_document(contents: &str) -> Result<PolicyDocument> {
        let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
        let document: PolicyDocument =
            serde_json::from_str(contents).context("invalid JSON policy")?;
        if document.version != POLICY_VERSION {
            bail!(
                "unsupported policy version {}; expected {} (migrate cooldown policies to version 2)",
                document.version,
                POLICY_VERSION
            );
        }
        Ok(document)
    }

    fn merge(&mut self, document: PolicyDocument) -> Result<()> {
        if self.cooldowns.len() + document.cooldowns.len() > MAX_COOLDOWNS {
            bail!("policy has more than {MAX_COOLDOWNS} cooldown entries");
        }
        if self.scan.excluded_directories.len() + document.scan.exclude_directories.len()
            > MAX_EXCLUSIONS
        {
            bail!("policy has more than {MAX_EXCLUSIONS} excluded directories");
        }
        let mut checks = self
            .cooldowns
            .iter()
            .map(|spec| (spec.resource.as_str(), spec.check.as_str()))
            .collect::<HashSet<_>>();
        let mut arms = self
            .cooldowns
            .iter()
            .map(|spec| (spec.resource.as_str(), spec.arm.as_str()))
            .collect::<HashSet<_>>();
        for spec in &document.cooldowns {
            if !valid_resource(&spec.resource) {
                bail!("invalid resource name `{}`", spec.resource);
            }
            if !valid_target(&spec.check) || !valid_target(&spec.arm) {
                bail!(
                    "invalid cooldown call target for resource `{}`",
                    spec.resource
                );
            }
            if spec.check == spec.arm {
                bail!("cooldown check and arm must differ for `{}`", spec.resource);
            }
            if !checks.insert((&spec.resource, &spec.check))
                || !arms.insert((&spec.resource, &spec.arm))
            {
                bail!("duplicate cooldown target for resource `{}`", spec.resource);
            }
        }
        let mut excluded = self
            .scan
            .excluded_directories
            .iter()
            .cloned()
            .collect::<HashSet<_>>();
        let mut new_exclusions = Vec::new();
        for value in &document.scan.exclude_directories {
            let path = valid_exclusion(value)?;
            if !excluded.insert(path.clone()) {
                bail!("duplicate excluded directory `{value}`");
            }
            new_exclusions.push(path);
        }
        self.cooldowns.extend(document.cooldowns);
        self.scan.excluded_directories.extend(new_exclusions);
        Ok(())
    }

    pub fn scan(&self) -> &ScanPolicy {
        &self.scan
    }
    pub fn cooldowns(&self) -> &[CooldownSpec] {
        &self.cooldowns
    }
}

fn valid_exclusion(value: &str) -> Result<PathBuf> {
    if value.is_empty()
        || value
            .chars()
            .any(|character| matches!(character, '\\' | ':' | '*' | '?'))
    {
        bail!("invalid excluded directory `{value}`; use a relative path with forward slashes");
    }
    let path = PathBuf::from(value);
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
        || value.split('/').any(str::is_empty)
    {
        bail!("invalid excluded directory `{value}`; use a relative path without `.` or `..`");
    }
    Ok(path)
}

fn valid_resource(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn valid_target(value: &str) -> bool {
    value.split('.').all(|part| {
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }) && value.contains('.')
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::Policy;

    static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn one_document_and_split_documents_have_the_same_result() {
        let combined = Policy::parse(r#"{"version":2,"scan":{"exclude_directories":["vendor/cache"]},"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#).unwrap();
        let split = Policy::from_arguments(&[
            r#"{"version":2,"scan":{"exclude_directories":["vendor/cache"]}}"#.into(),
            r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#.into(),
        ]).unwrap();
        assert_eq!(combined.cooldowns().len(), split.cooldowns().len());
        assert_eq!(
            combined.scan().excluded_directories(),
            split.scan().excluded_directories()
        );
    }

    #[test]
    fn rejects_old_versions_conflicts_and_unsafe_paths() {
        for json in [
            r#"{"version":1,"cooldowns":[]}"#,
            r#"{"version":2,"scan":{"exclude_directories":["../target"]}}"#,
            r#"{"version":2,"scan":{"exclude_directories":["C:/target"]}}"#,
            r#"{"version":2,"scan":{"exclude_directories":["*/target"]}}"#,
            r#"{"version":2,"extra":true}"#,
        ] {
            assert!(Policy::parse(json).is_err(), "accepted {json}");
        }
        let duplicate = r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#;
        assert!(Policy::from_arguments(&[duplicate.into(), duplicate.into()]).is_err());
    }

    #[test]
    fn loads_a_policy_file_and_inline_json_together() {
        let file = std::env::temp_dir().join(format!(
            "fxsec-policy-{}-{}.json",
            std::process::id(),
            NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(
            &file,
            "\u{feff}{\"version\":2,\"scan\":{\"exclude_directories\":[\"vendor/cache\"]}}",
        )
        .expect("write policy");
        let policy = Policy::from_arguments(&[
            file.to_string_lossy().into_owned(),
            r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#.into(),
        ]);
        fs::remove_file(&file).expect("remove policy");
        let policy = policy.expect("load and merge policies");
        assert_eq!(policy.cooldowns().len(), 1);
        assert_eq!(policy.scan().excluded_directories().len(), 2);
    }
}
