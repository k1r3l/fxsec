//! Unit tests for FXSEC004, grouped by topic. Shared helpers live here.

use std::path::PathBuf;

use crate::{
    analysis::{ExecutionSide, Finding, Resource, ResourceManifest, Rule, Severity, SourceFile},
    frontend::lua::parse_source,
};

use super::{
    ConfiguredNetworkEventRule, InsecureNetworkEventRule, RULE_ID,
    model::{self, HandlerKind, ParameterTrust},
};
use crate::policy::Policy;

mod cooldowns;
mod frameworks;
mod guards;
mod payment;
mod policy;
mod registration;
mod sinks;

fn configured_cooldown_rule(check: &str, arm: &str, resource: &str) -> ConfiguredNetworkEventRule {
    let json = format!(
        r#"{{"version":2,"cooldowns":[{{"resource":"{resource}","check":"{check}","arm":"{arm}"}}]}}"#
    );
    ConfiguredNetworkEventRule(Policy::parse(&json).unwrap())
}

fn findings_for(source: &str) -> Vec<Finding> {
    let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
    InsecureNetworkEventRule.analyze(&resource)
}

/// Findings for server files loaded in the order given, as the manifest
/// lists them.
fn findings_for_server_files(files: &[(&str, &str)]) -> Vec<Finding> {
    let root = PathBuf::from("fixture");
    let scripts = files
        .iter()
        .map(|(path, _)| format!("'{path}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let manifest = ResourceManifest::new(
        root.clone(),
        root.join("fxmanifest.lua"),
        parse_source(&format!("server_scripts {{ {scripts} }}"))
            .expect("test manifest should parse")
            .ast,
    );
    let resource = Resource::new(
        root.clone(),
        files
            .iter()
            .map(|(path, source)| source_file(&root, path, source))
            .collect(),
    )
    .with_manifests(vec![manifest]);
    InsecureNetworkEventRule.analyze(&resource)
}

fn handler_names(source: &str) -> Vec<String> {
    let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
    super::model::EventModel::from_resource(&resource)
        .handlers()
        .iter()
        .map(|handler| handler.event_name.clone())
        .collect()
}

fn resource_with_source(path: &str, source: &str, side: ExecutionSide) -> Resource {
    let root = PathBuf::from("fixture");
    let manifest_source = match side {
        ExecutionSide::Client => "client_script 'client/events.lua'",
        ExecutionSide::Server | ExecutionSide::Shared | ExecutionSide::Unknown => {
            "server_script 'server/events.lua'"
        }
    };
    let manifest = ResourceManifest::new(
        root.clone(),
        root.join("fxmanifest.lua"),
        parse_source(manifest_source)
            .expect("test manifest should parse")
            .ast,
    );
    Resource::new(
        root.clone(),
        vec![SourceFile::new(
            root.join(path),
            parse_source(source).expect("test source should parse").ast,
        )],
    )
    .with_manifests(vec![manifest])
}

fn source_file(root: &std::path::Path, path: &str, source: &str) -> SourceFile {
    SourceFile::new(
        root.join(path),
        parse_source(source).expect("test source should parse").ast,
    )
}
