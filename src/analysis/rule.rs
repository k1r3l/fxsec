use super::{Finding, Resource};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleMetadata {
    pub id: &'static str,
    pub slug: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// Human-readable severity range. Rules whose severity depends on context should not expose a
    /// misleading single default severity.
    pub severity: &'static str,
}

pub trait Rule: Send + Sync {
    fn metadata(&self) -> RuleMetadata;
    fn analyze(&self, resource: &Resource) -> Vec<Finding>;
}

#[derive(Default)]
pub struct RuleRegistry {
    rules: Vec<Box<dyn Rule>>,
}

impl RuleRegistry {
    pub fn with_default_rules() -> Self {
        let mut registry = Self::default();
        registry.register(super::rules::DynamicCodeExecutionRule);
        registry.register(super::rules::InsecureFxmanifestRule);
        registry
    }

    pub fn register(&mut self, rule: impl Rule + 'static) {
        self.rules.push(Box::new(rule));
    }

    pub fn analyze(&self, resource: &Resource) -> Vec<Finding> {
        self.rules
            .iter()
            .flat_map(|rule| rule.analyze(resource))
            .collect()
    }

    pub fn metadata(&self) -> impl Iterator<Item = RuleMetadata> + '_ {
        self.rules.iter().map(|rule| rule.metadata())
    }
}
