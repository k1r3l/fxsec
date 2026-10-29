use std::{collections::HashSet, fs, path::Path};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CooldownPolicy {
    version: u32,
    cooldowns: Vec<CooldownSpec>,
}

impl Default for CooldownPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            cooldowns: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CooldownSpec {
    pub resource: String,
    pub check: String,
    pub arm: String,
}

impl CooldownPolicy {
    pub fn load(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read policy `{}`", path.display()))?;
        Self::parse(&contents).with_context(|| format!("invalid policy `{}`", path.display()))
    }

    pub fn parse(contents: &str) -> Result<Self> {
        let policy: Self = serde_json::from_str(contents).context("invalid JSON policy")?;
        if policy.version != 1 {
            bail!("unsupported policy version {}; expected 1", policy.version);
        }
        if policy.cooldowns.len() > 128 {
            bail!("policy has more than 128 cooldown entries");
        }
        let mut checks = HashSet::new();
        let mut arms = HashSet::new();
        for spec in &policy.cooldowns {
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
        Ok(policy)
    }

    pub fn specs(&self) -> &[CooldownSpec] {
        &self.cooldowns
    }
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
    use super::CooldownPolicy;

    #[test]
    fn validates_policy_shape_and_targets() {
        let good = r#"{"version":1,"cooldowns":[{"resource":"delivery","check":"exports.cooldowns.isActive","arm":"exports.cooldowns.start"}]}"#;
        assert_eq!(CooldownPolicy::parse(good).unwrap().specs().len(), 1);
        for bad in [
            r#"{"version":2,"cooldowns":[]}"#,
            r#"{"version":1,"cooldowns":[],"extra":true}"#,
            r#"{"version":1,"cooldowns":[{"resource":"../delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#,
            r#"{"version":1,"cooldowns":[{"resource":"delivery","check":"Cooldown[foo]","arm":"Cooldown.Start"}]}"#,
            r#"{"version":1,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.IsActive"}]}"#,
            r#"{"version":1,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"},{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Other"}]}"#,
        ] {
            assert!(CooldownPolicy::parse(bad).is_err(), "accepted {bad}");
        }
    }
}
