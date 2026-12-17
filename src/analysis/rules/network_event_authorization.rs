mod flow;
mod model;

use crate::analysis::{Finding, Location, Resource, Rule, RuleMetadata, Severity};

use crate::policy::Policy;
use model::EventModel;

const RULE_ID: &str = "FXSEC004";

pub struct InsecureNetworkEventRule;

pub(crate) struct ConfiguredNetworkEventRule(pub Policy);

impl Rule for InsecureNetworkEventRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: RULE_ID,
            slug: "network-event-authorization",
            title: "Insecure network event authorization",
            description: "Models server-reachable FiveM event and callback handlers before evaluating client-controlled data and authorization guards.",
            severity: "info-critical",
        }
    }

    fn analyze(&self, resource: &Resource) -> Vec<Finding> {
        analyze_resource(resource, &Policy::default())
    }
}

impl Rule for ConfiguredNetworkEventRule {
    fn metadata(&self) -> RuleMetadata {
        InsecureNetworkEventRule.metadata()
    }

    fn analyze(&self, resource: &Resource) -> Vec<Finding> {
        analyze_resource(resource, &self.0)
    }
}

fn analyze_resource(resource: &Resource, policy: &Policy) -> Vec<Finding> {
    let model = EventModel::from_resource_with_policy(resource, policy);
    let resource_name = resource
        .root()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let mut findings = flow::analyze(&model, policy, resource_name);
    if let Some(path) = model.incomplete_path() {
        findings.push(Finding {
            rule_id: RULE_ID,
            severity: Severity::Info,
            message: "[analysis-incomplete] Event registration analysis reached its work or call-depth limit; later handlers may be missed.".to_owned(),
            location: Location {
                path: path.to_path_buf(),
                line: 1,
                column: 1,
                end_line: None,
                end_column: None,
            },
        });
    } else {
        findings.extend(model.local_handlers().iter().map(|handler| Finding {
                rule_id: RULE_ID,
                severity: Severity::Low,
                message: format!(
                    "Event handler `{}` has no static RegisterNetEvent or RegisterServerEvent registration in this resource and is treated as local-only.",
                    handler.event_name
                ),
                location: Location {
                    path: handler.path.clone(),
                    line: handler.line,
                    column: handler.column,
                    end_line: None,
                    end_column: None,
                },
            }));
    }
    findings
}

#[cfg(test)]
mod tests;
