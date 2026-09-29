use std::path::Path;

use full_moon::ast::Ast;

use super::Finding;

pub trait Rule: Send + Sync {
    fn id(&self) -> &'static str;
    fn analyze(&self, path: &Path, ast: &Ast) -> Vec<Finding>;
}

#[derive(Default)]
pub struct RuleRegistry {
    rules: Vec<Box<dyn Rule>>,
}

impl RuleRegistry {
    pub fn with_default_rules() -> Self {
        let mut registry = Self::default();
        registry.register(super::rules::DynamicCodeExecutionRule);
        registry
    }

    pub fn register(&mut self, rule: impl Rule + 'static) {
        self.rules.push(Box::new(rule));
    }

    pub fn analyze(&self, path: &Path, ast: &Ast) -> Vec<Finding> {
        self.rules
            .iter()
            .flat_map(|rule| rule.analyze(path, ast))
            .collect()
    }

    pub fn ids(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.rules.iter().map(|rule| rule.id())
    }
}
