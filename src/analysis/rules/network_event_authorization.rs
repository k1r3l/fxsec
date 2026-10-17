mod flow;
mod model;

use crate::analysis::{Finding, Location, Resource, Rule, RuleMetadata, Severity};

use model::EventModel;

const RULE_ID: &str = "FXSEC004";

pub struct InsecureNetworkEventRule;

impl Rule for InsecureNetworkEventRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: RULE_ID,
            slug: "network-event-authorization",
            title: "Insecure network event authorization",
            description: "Models server-reachable FiveM event and callback handlers before evaluating client-controlled data and authorization guards.",
            severity: "low-critical",
        }
    }

    fn analyze(&self, resource: &Resource) -> Vec<Finding> {
        let model = EventModel::from_resource(resource);
        let mut findings = flow::analyze(&model);
        findings.extend(model
            .local_handlers()
            .iter()
            .map(|handler| Finding {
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
            })
        );
        findings
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        analysis::{ExecutionSide, Resource, ResourceManifest, Rule, SourceFile},
        frontend::lua::parse_source,
    };

    use super::{
        InsecureNetworkEventRule, RULE_ID,
        model::{HandlerKind, ParameterTrust},
    };

    #[test]
    fn models_net_events_callbacks_and_split_handlers() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local NAME = 'constant:' .. 'event'
                local function named(amount) end
                RegisterNetEvent(NAME, named)
                RegisterNetEvent('split:event')
                AddEventHandler('split:event', function(amount) end)
                RegisterServerEvent('legacy:event', function(amount) end)
                lib.callback.register('ox:event', function(source, amount) end)
                QBCore.Functions.CreateCallback('qb:event', function(source, cb, amount) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);
        let names = model
            .handlers()
            .iter()
            .map(|handler| handler.event_name.as_str())
            .collect::<Vec<_>>();

        assert_eq!(
            names,
            [
                "constant:event",
                "split:event",
                "legacy:event",
                "ox:event",
                "qb:event"
            ]
        );
        assert_eq!(model.local_handlers().len(), 0);
        assert_eq!(
            model.handlers()[3]
                .parameters
                .iter()
                .map(|parameter| parameter.trust)
                .collect::<Vec<_>>(),
            [
                ParameterTrust::TrustedSource,
                ParameterTrust::ClientControlled
            ]
        );
        assert_eq!(
            model.handlers()[4]
                .parameters
                .iter()
                .map(|parameter| parameter.trust)
                .collect::<Vec<_>>(),
            [
                ParameterTrust::TrustedSource,
                ParameterTrust::Callback,
                ParameterTrust::ClientControlled,
            ]
        );
        assert_eq!(model.handlers()[2].kind, HandlerKind::NetworkEvent);
        assert_eq!(model.handlers()[3].kind, HandlerKind::Callback);
    }

    #[test]
    fn resolves_split_registration_across_server_files() {
        let root = PathBuf::from("fixture");
        let manifest = ResourceManifest::new(
            root.clone(),
            root.join("fxmanifest.lua"),
            parse_source("server_scripts { 'server/*.lua' }")
                .expect("test manifest should parse")
                .ast,
        );
        let resource = Resource::new(
            root.clone(),
            vec![
                source_file(
                    &root,
                    "server/register.lua",
                    "RegisterNetEvent('cross:file')",
                ),
                source_file(
                    &root,
                    "server/handler.lua",
                    "AddEventHandler('cross:file', function(amount) end)",
                ),
            ],
        )
        .with_manifests(vec![manifest]);
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "cross:file");
        assert!(model.local_handlers().is_empty());
    }

    #[test]
    fn reports_unregistered_handlers_as_low_confidence_local_only() {
        let resource = resource_with_source(
            "server/events.lua",
            "AddEventHandler('local:event', function(amount) exports.qbx_core:AddMoney(source, 'cash', amount) end)",
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Low);
        assert!(findings[0].message.contains("local:event"));
    }

    #[test]
    fn trusts_callback_source_but_not_callback_payload() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                lib.callback.register('pay', function(source, amount)
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );

        let findings = InsecureNetworkEventRule.analyze(&resource);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
    }

    #[test]
    fn ignores_client_only_event_registrations() {
        let resource = resource_with_source(
            "client/events.lua",
            "RegisterNetEvent('client:event', function(payload) end)",
            ExecutionSide::Client,
        );

        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn reports_client_value_and_identity_at_a_money_sink() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('pay', function(target, amount)
                    local total = amount * 2
                    exports.qbx_core:AddMoney(target, 'cash', total)
                end)
            "#,
            ExecutionSide::Server,
        );

        let findings = InsecureNetworkEventRule.analyze(&resource);

        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|finding| {
            finding.severity == crate::analysis::Severity::Critical
                && finding.message.contains("[client-value-to-sink]")
        }));
        assert!(findings.iter().any(|finding| {
            finding.severity == crate::analysis::Severity::High
                && finding.message.contains("[client-identity]")
        }));
        assert!(findings.iter().all(|finding| finding.location.line == 4));
    }

    #[test]
    fn reports_direct_command_sql_http_and_file_sinks() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('unsafe', function(plate, command, url, path, contents)
                    local query = 'SELECT * FROM players WHERE plate = ' .. plate
                    MySQL.query.await(query)
                    ExecuteCommand(command)
                    PerformHttpRequest(url, function() end)
                    SaveResourceFile(GetCurrentResourceName(), path, contents, -1)
                end)
            "#,
            ExecutionSide::Server,
        );

        let findings = InsecureNetworkEventRule.analyze(&resource);
        let categories = findings
            .iter()
            .map(|finding| finding.message.as_str())
            .collect::<Vec<_>>();

        assert!(categories.iter().any(|message| message.contains("[sqli]")));
        assert!(
            categories
                .iter()
                .any(|message| message.contains("[client-controlled-command]"))
        );
        assert!(
            categories
                .iter()
                .any(|message| message.contains("[client-controlled-url]"))
        );
        assert_eq!(
            categories
                .iter()
                .filter(|message| message.contains("[client-controlled-file-path]"))
                .count(),
            2
        );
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
}
