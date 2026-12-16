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
mod tests {
    use std::path::PathBuf;

    use crate::{
        analysis::{
            ExecutionSide, Finding, Resource, ResourceManifest, Rule, Severity, SourceFile,
        },
        frontend::lua::parse_source,
    };

    use super::{
        ConfiguredNetworkEventRule, InsecureNetworkEventRule, RULE_ID,
        model::{HandlerKind, ParameterTrust},
    };
    use crate::policy::Policy;

    fn configured_cooldown_rule(
        check: &str,
        arm: &str,
        resource: &str,
    ) -> ConfiguredNetworkEventRule {
        let json = format!(
            r#"{{"version":2,"cooldowns":[{{"resource":"{resource}","check":"{check}","arm":"{arm}"}}]}}"#
        );
        ConfiguredNetworkEventRule(Policy::parse(&json).unwrap())
    }

    #[test]
    fn custom_callback_profile_preserves_client_payload_trust() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_reply_payload"}],"sinks":[{"target":"MyCore.GrantCash","kind":"money_add","arguments":{"recipient":1,"account":2,"amount":3}}]}]}"#).unwrap();
        let resource = resource_with_source(
            "server/events.lua",
            "MyCore.RegisterCallback('grant', function(src, reply, amount) MyCore.GrantCash(src, 'cash', amount) end)",
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource_with_policy(&resource, &policy);
        assert_eq!(model.handlers().len(), 1);
        assert_eq!(
            model.handlers()[0].parameters[0].trust,
            ParameterTrust::TrustedSource
        );
        assert_eq!(
            model.handlers()[0].parameters[1].trust,
            ParameterTrust::Callback
        );
        assert_eq!(
            model.handlers()[0].parameters[2].trust,
            ParameterTrust::ClientControlled
        );
        let findings = ConfiguredNetworkEventRule(policy).analyze(&resource);
        assert!(
            findings
                .iter()
                .any(|finding| finding.severity == Severity::Critical
                    && finding.message.contains("client-value-to-sink"))
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn custom_callback_profile_rejects_shadowed_and_reassigned_registration() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}]}"#).unwrap();
        for source in [
            "local MyCore = {}; MyCore.RegisterCallback('grant', function(src, amount) end)",
            "MyCore.RegisterCallback = function() end; MyCore.RegisterCallback('grant', function(src, amount) end)",
        ] {
            let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
            let model = super::model::EventModel::from_resource_with_policy(&resource, &policy);
            assert!(
                model.handlers().is_empty(),
                "modeled a fake registration: {source}"
            );
        }
    }

    #[test]
    fn core_object_factories_keep_framework_callbacks_recognized() {
        let handlers = |source: &str| {
            let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
            super::model::EventModel::from_resource_with_policy(&resource, &Policy::default())
                .handlers()
                .len()
        };
        let callback = "Functions.CreateCallback('cb', function(source, cb, item) end)";
        for registered in [
            format!("local QBCore = exports['qb-core']:GetCoreObject()\nQBCore.{callback}"),
            format!("QBCore = exports['qb-core']:GetCoreObject()\nQBCore.{callback}"),
            format!("local Core = exports['qb-core']:GetCoreObject()\nCore.{callback}"),
            format!("local QBCore = exports['qb-core'].GetCoreObject()\nQBCore.{callback}"),
            format!(
                "local key = 'qb-core'\nlocal QBCore = exports[key]:GetCoreObject()\nQBCore.{callback}"
            ),
            format!("local QBCore = QBCore\nQBCore.{callback}"),
        ] {
            assert_eq!(
                handlers(&registered),
                1,
                "missed registration: {registered}"
            );
        }
        for unregistered in [
            // Another resource's factory, or an unrelated call, is not the core object.
            format!("local QBCore = exports['qb-other']:GetCoreObject()\nQBCore.{callback}"),
            format!("local QBCore = GetCoreObject()\nQBCore.{callback}"),
            // Indexing the result yields a different value.
            format!("local QBCore = exports['qb-core']:GetCoreObject().Shared\nQBCore.{callback}"),
            // A shadowed `exports` is not the native export table.
            format!(
                "local exports = {{}}\nlocal QBCore = exports['qb-core']:GetCoreObject()\nQBCore.{callback}"
            ),
            // Replacing the callback field through the alias replaces the native.
            format!(
                "local QBCore = exports['qb-core']:GetCoreObject()\nQBCore.Functions.CreateCallback = function() end\nQBCore.{callback}"
            ),
            format!(
                "local QBCore = exports['qb-core']:GetCoreObject()\nQBCore = {{}}\nQBCore.{callback}"
            ),
        ] {
            assert_eq!(
                handlers(&unregistered),
                0,
                "modeled a fake registration: {unregistered}"
            );
        }
    }

    #[test]
    fn verified_privilege_downgrades_asset_findings_for_manual_review() {
        let findings = InsecureNetworkEventRule.analyze(&resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('give', function(target, amount) if not IsPlayerAceAllowed(source, 'admin') then return end; exports.qbx_core:AddMoney(target, 'bank', amount) end)",
            ExecutionSide::Server,
        ));
        for category in ["[client-value-to-sink]", "[client-identity]"] {
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.severity == Severity::Low
                        && finding.message.contains(category)
                        && finding.message.contains("review manually")),
                "{category}: {findings:?}"
            );
        }
        assert!(
            findings
                .iter()
                .all(|finding| finding.severity == Severity::Low)
        );

        // Only the guarded branch is privileged.
        let unguarded = InsecureNetworkEventRule.analyze(&resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('give', function(target, amount) if IsPlayerAceAllowed(source, 'admin') then print('admin') end; exports.qbx_core:AddMoney(target, 'bank', amount) end)",
            ExecutionSide::Server,
        ));
        assert!(
            unguarded
                .iter()
                .any(|finding| finding.severity == Severity::Critical),
            "{unguarded:?}"
        );
    }

    #[test]
    fn sql_query_contracts_come_from_policy() {
        let source = "RegisterNetEvent('find', function(name) exports.ghmattimysql:execute(\"SELECT * FROM users WHERE name = '\" .. name .. \"'\") end)";
        let findings_with = |policy: Policy| {
            ConfiguredNetworkEventRule(policy).analyze(&resource_with_source(
                "server/events.lua",
                source,
                ExecutionSide::Server,
            ))
        };
        assert!(findings_with(Policy::default()).is_empty());
        let custom = findings_with(
            Policy::parse(r#"{"version":2,"frameworks":[{"id":"ghmattimysql","sql_queries":[{"target":"exports.ghmattimysql.execute","arguments":{"query":1}}]}]}"#)
                .unwrap(),
        );
        assert!(
            custom
                .iter()
                .any(|finding| finding.message.contains("[sqli]")),
            "{custom:?}"
        );
        // A query in another argument position is not read from the first one.
        let shifted = findings_with(
            Policy::parse(r#"{"version":2,"frameworks":[{"id":"ghmattimysql","sql_queries":[{"target":"exports.ghmattimysql.execute","arguments":{"query":2}}]}]}"#)
                .unwrap(),
        );
        assert!(shifted.is_empty(), "{shifted:?}");
        // Unrelated tables under the MySQL name are not query APIs.
        let unrelated = InsecureNetworkEventRule.analyze(&resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('log', function(name) MySQL.ready(name); MySQL.Custom.log(name) end)",
            ExecutionSide::Server,
        ));
        assert!(unrelated.is_empty(), "{unrelated:?}");
        for json in [
            r#"{"version":2,"frameworks":[{"id":"x","sql_queries":[{"target":"exports.db.query","arguments":{"query":0}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","sql_queries":[{"target":"exports.db.query","arguments":{}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","sql_queries":[{"target":"MySQL.query","arguments":{"query":2}}]}]}"#,
        ] {
            assert!(Policy::parse(json).is_err(), "accepted {json}");
        }
    }

    #[test]
    fn server_config_roots_come_from_policy() {
        let shop = "RegisterNetEvent('buy', function(item) local player = QBCore.Functions.GetPlayer(source); if not player then return end; local price = Shared.Items[item]; if not price then return end; if player.Functions.RemoveMoney('cash', price) then player.Functions.AddItem(item, 1) end end)";
        let reward = "RegisterNetEvent('pay', function() local player = QBCore.Functions.GetPlayer(source); player.Functions.AddMoney('cash', Shared.Reward) end)";
        let findings = |policy: &Policy, source: &str| {
            ConfiguredNetworkEventRule(policy.clone()).analyze(&resource_with_source(
                "server/events.lua",
                source,
                ExecutionSide::Server,
            ))
        };
        let has = |findings: &[crate::analysis::Finding], category: &str| {
            findings
                .iter()
                .any(|finding| finding.message.contains(category))
        };

        // Without a declaration, `Shared` is neither a catalog nor a server reward.
        let default = Policy::default();
        assert!(has(&findings(&default, shop), "client-value-to-sink"));
        assert!(!has(&findings(&default, reward), "unguarded-reward"));

        for json in [
            r#"{"version":2,"server_config":[{"root":"Shared"}]}"#,
            r#"{"version":2,"server_config":[{"root":"Shared","resource":"fixture"}]}"#,
        ] {
            let policy = Policy::parse(json).unwrap();
            let shop_findings = findings(&policy, shop);
            assert!(shop_findings.is_empty(), "{json}: {shop_findings:?}");
            assert!(
                has(&findings(&policy, reward), "unguarded-reward"),
                "{json}"
            );
        }

        let other_resource = Policy::parse(
            r#"{"version":2,"server_config":[{"root":"Shared","resource":"other"}]}"#,
        )
        .unwrap();
        assert!(has(
            &findings(&other_resource, shop),
            "client-value-to-sink"
        ));

        // A handler local with the root's name is not server configuration.
        let policy = Policy::parse(r#"{"version":2,"server_config":[{"root":"Shared"}]}"#).unwrap();
        let shadowed = findings(
            &policy,
            "RegisterNetEvent('buy', function(item, Shared) local player = QBCore.Functions.GetPlayer(source); local price = Shared.Items[item]; if not price then return end; if player.Functions.RemoveMoney('cash', price) then player.Functions.AddItem(item, 1) end end)",
        );
        assert!(has(&shadowed, "client-value-to-sink"), "{shadowed:?}");

        for json in [
            r#"{"version":2,"server_config":[{"root":"Shared.Items"}]}"#,
            r#"{"version":2,"server_config":[{"root":""}]}"#,
            r#"{"version":2,"server_config":[{"root":"Shared","resource":"bad name"}]}"#,
            r#"{"version":2,"server_config":[{"root":"Shared","extra":true}]}"#,
        ] {
            assert!(Policy::parse(json).is_err(), "accepted {json}");
        }
    }

    #[test]
    fn rejects_invalid_core_object_contracts() {
        for json in [
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"factory":"GetCoreObject","root":"X"}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"factory":"exports.x..Get","root":"X"}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"factory":"exports.x.Get","root":"X.Y"}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"factory":"exports.x.Get","root":""}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"factory":"exports.qb-core.GetCoreObject","root":"Other"}]}]}"#,
        ] {
            assert!(Policy::parse(json).is_err(), "accepted {json}");
        }
        assert!(Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"factory":"exports.my-core.GetObject","root":"MyCore"}]}]}"#).is_ok());
    }

    #[test]
    fn custom_player_methods_use_declared_argument_roles() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","player_lookups":["MyCore.GetPlayer"],"player_methods":[{"method":"wallet.deposit","kind":"money_add","arguments":{"amount":2}},{"method":"bag.put","kind":"inventory_add","arguments":{"item":2,"amount":1}}]}]}"#).unwrap();
        let findings_for = |source: &str| {
            ConfiguredNetworkEventRule(policy.clone()).analyze(&resource_with_source(
                "server/events.lua",
                source,
                ExecutionSide::Server,
            ))
        };

        let amount = findings_for(
            "RegisterNetEvent('pay', function(amount) local p = MyCore.GetPlayer(source); p.wallet.deposit('salary', amount) end)",
        );
        assert!(
            amount
                .iter()
                .any(|finding| finding.severity == Severity::Critical
                    && finding
                        .message
                        .contains("Client-controlled value reaches a money")),
            "{amount:?}"
        );
        let reason_only = findings_for(
            "RegisterNetEvent('pay', function(reason) local p = MyCore.GetPlayer(source); p.wallet.deposit(reason, 10) end)",
        );
        assert!(
            reason_only
                .iter()
                .all(|finding| !finding.message.contains("client-value-to-sink")),
            "{reason_only:?}"
        );

        let item = findings_for(
            "RegisterNetEvent('give', function(count) local p = MyCore.GetPlayer(source); p.bag.put(count, 'bread') end)",
        );
        assert!(
            item.iter()
                .any(|finding| finding.message.contains("Client-controlled amount")),
            "{item:?}"
        );
        assert!(
            item.iter()
                .all(|finding| !finding.message.contains("Client-controlled item")),
            "{item:?}"
        );

        // A receiver that is not a configured player lookup result is not a sink.
        let unrelated = findings_for(
            "RegisterNetEvent('pay', function(amount) local p = Other.Get(source); p.wallet.deposit('salary', amount) end)",
        );
        assert!(unrelated.is_empty(), "{unrelated:?}");
    }

    #[test]
    fn custom_lookup_and_inventory_sink_use_existing_flow_contracts() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","player_lookups":["MyCore.GetPlayer"],"sinks":[{"target":"MyCore.GiveItem","kind":"inventory_add","arguments":{"recipient":1,"item":2,"amount":3}}]}]}"#).unwrap();
        let guarded = resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('moderate', function() local player = MyCore.GetPlayer(source); if player.PlayerData.job.name ~= 'police' then return end; DropPlayer(source) end)",
            ExecutionSide::Server,
        );
        assert!(
            ConfiguredNetworkEventRule(policy.clone())
                .analyze(&guarded)
                .is_empty()
        );
        assert!(
            InsecureNetworkEventRule
                .analyze(&guarded)
                .iter()
                .any(|finding| finding.message.contains("missing-authorization"))
        );

        let client_selected = resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('moderate', function(target) local player = MyCore.GetPlayer(target); if player.PlayerData.job.name ~= 'police' then return end; DropPlayer(source) end)",
            ExecutionSide::Server,
        );
        let client_findings = ConfiguredNetworkEventRule(policy.clone()).analyze(&client_selected);
        assert!(
            client_findings
                .iter()
                .any(|finding| finding.message.contains("guard-on-client-data")),
            "{client_findings:?}"
        );

        let grant = resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('grant', function(item) MyCore.GiveItem(source, item, 1); MyCore.Unrelated(source, item, 1) end)",
            ExecutionSide::Server,
        );
        let findings = ConfiguredNetworkEventRule(policy).analyze(&grant);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.message.contains("client-value-to-sink"))
                .count(),
            1
        );
        assert!(InsecureNetworkEventRule.analyze(&grant).is_empty());
    }

    #[test]
    fn custom_callback_alias_keeps_registration_provenance() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}]}"#).unwrap();
        let resource = resource_with_source(
            "server/events.lua",
            "local register = MyCore.RegisterCallback; local function handler(src, amount) ExecuteCommand(amount) end; register('run', handler)",
            ExecutionSide::Server,
        );
        let findings = ConfiguredNetworkEventRule(policy).analyze(&resource);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("client-controlled-command"))
        );
    }

    #[test]
    fn configured_cooldown_requires_check_then_arm_on_the_reward_path() {
        let source = r#"
            RegisterNetEvent('reward', function()
                if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                if Cooldown.IsActive(source) then return end
                Cooldown.Start(source)
                exports.qbx_core:AddMoney(source, 'cash', Config.reward)
            end)
        "#;
        let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
        assert!(
            configured_cooldown_rule("Cooldown.IsActive", "Cooldown.Start", "fixture")
                .analyze(&resource)
                .is_empty()
        );
        let guarded_branch = source.replace(
            "if Cooldown.IsActive(source) then return end\n                Cooldown.Start(source)\n                exports.qbx_core:AddMoney(source, 'cash', Config.reward)",
            "if not Cooldown.IsActive(source) then\n                    Cooldown.Start(source)\n                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)\n                end",
        );
        assert_ne!(guarded_branch, source);
        assert!(
            configured_cooldown_rule("Cooldown.IsActive", "Cooldown.Start", "fixture")
                .analyze(&resource_with_source(
                    "server/events.lua",
                    &guarded_branch,
                    ExecutionSide::Server
                ))
                .is_empty()
        );
        let equality_branch = guarded_branch.replace(
            "if not Cooldown.IsActive(source) then",
            "if Cooldown.IsActive(source) == false then",
        );
        assert_ne!(equality_branch, guarded_branch);
        assert!(
            configured_cooldown_rule("Cooldown.IsActive", "Cooldown.Start", "fixture")
                .analyze(&resource_with_source(
                    "server/events.lua",
                    &equality_branch,
                    ExecutionSide::Server
                ))
                .is_empty()
        );
        for condition in [
            "if Cooldown.IsActive(source) == true then return end",
            "if true == Cooldown.IsActive(source) then return end",
            "if Cooldown.IsActive(source) ~= false then return end",
        ] {
            let variant = source.replace("if Cooldown.IsActive(source) then return end", condition);
            assert!(
                configured_cooldown_rule("Cooldown.IsActive", "Cooldown.Start", "fixture")
                    .analyze(&resource_with_source(
                        "server/events.lua",
                        &variant,
                        ExecutionSide::Server
                    ))
                    .is_empty(),
                "expected protected reward for {condition}"
            );
        }
        assert!(
            InsecureNetworkEventRule.analyze(&resource)[0]
                .message
                .contains("[unguarded-reward]")
        );

        for bad in [
            source.replace("Cooldown.Start(source)", ""),
            source.replace("Cooldown.Start(source)", "Cooldown.Start(anotherPlayer)"),
            source.replace("Cooldown.Start(source)", "Cooldown.Start(source, 0)"),
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "if Cooldown.IsActive(otherPlayer) then return end",
            ),
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "if Cooldown.IsActive(source, 0) then return end",
            ),
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "if Cooldown.IsActive(source).other then return end",
            ),
            source.replace(
                "if Cooldown.IsActive(source) then return end\n                Cooldown.Start(source)",
                "Cooldown.Start(source)\n                if Cooldown.IsActive(source) then return end",
            ),
            source.replace(
                "Cooldown.Start(source)",
                "if Config.optional then Cooldown.Start(source) end",
            ),
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "if not Cooldown.IsActive(source) then return end",
            ),
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "if Cooldown.IsActive(source) and Config.extra then return end",
            ),
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "if Cooldown.IsActive(source) == false then return end",
            ),
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "if Cooldown.IsActive(source) == 1 then return end",
            ),
        ] {
            let resource = resource_with_source("server/events.lua", &bad, ExecutionSide::Server);
            let findings = configured_cooldown_rule("Cooldown.IsActive", "Cooldown.Start", "fixture")
                .analyze(&resource);
            assert_eq!(findings.len(), 1, "expected one finding for {bad}");
            assert!(findings[0].message.contains("[unguarded-reward]"));
        }
    }

    #[test]
    fn configured_cooldown_is_resource_scoped_and_respects_shadowing() {
        let source = r#"
            RegisterNetEvent('reward', function()
                if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                if Cooldown.IsActive(source) then return end
                Cooldown.Start(source)
                exports.qbx_core:AddMoney(source, 'cash', Config.reward)
            end)
        "#;
        let rule = configured_cooldown_rule("Cooldown.IsActive", "Cooldown.Start", "elsewhere");
        assert_eq!(
            rule.analyze(&resource_with_source(
                "server/events.lua",
                source,
                ExecutionSide::Server
            ))
            .len(),
            1
        );

        let shadowed = source.replace(
            "if Cooldown.IsActive(source) then return end",
            "local Cooldown = {}\n                if Cooldown.IsActive(source) then return end",
        );
        let rule = configured_cooldown_rule("Cooldown.IsActive", "Cooldown.Start", "fixture");
        assert_eq!(
            rule.analyze(&resource_with_source(
                "server/events.lua",
                &shadowed,
                ExecutionSide::Server
            ))
            .len(),
            1
        );

        for changed in [
            source.replace(
                "if Cooldown.IsActive(source) then return end",
                "Cooldown.IsActive = function() return false end\n                if Cooldown.IsActive(source) then return end",
            ),
            source.replace(
                "Cooldown.Start(source)",
                "Cooldown.Start = function() end\n                Cooldown.Start(source)",
            ),
        ] {
            assert_eq!(
                rule.analyze(&resource_with_source(
                    "server/events.lua",
                    &changed,
                    ExecutionSide::Server
                ))
                .len(),
                1
            );
        }
    }

    #[test]
    fn configured_cooldown_resolves_literal_export_index_only() {
        let source = r#"
            RegisterNetEvent('reward', function()
                if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                if exports['cooldowns']:isActive(source) then return end
                exports['cooldowns']:start(source)
                exports.qbx_core:AddMoney(source, 'cash', Config.reward)
            end)
        "#;
        let rule = configured_cooldown_rule(
            "exports.cooldowns.isActive",
            "exports.cooldowns.start",
            "fixture",
        );
        assert!(
            rule.analyze(&resource_with_source(
                "server/events.lua",
                source,
                ExecutionSide::Server
            ))
            .is_empty()
        );
        let dynamic = source.replace("['cooldowns']", "[Config.cooldownResource]");
        assert_eq!(
            rule.analyze(&resource_with_source(
                "server/events.lua",
                &dynamic,
                ExecutionSide::Server
            ))
            .len(),
            1
        );
    }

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
    fn resolves_constants_and_named_handlers_at_their_lexical_binding() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local event_name = 'outer:event'
                local function handler(outer_value) end
                do
                    local event_name = 'inner:event'
                    local function handler(inner_value) end
                end
                RegisterNetEvent(event_name, handler)

                local stale_name = 'stale:event'
                stale_name = get_dynamic_event_name()
                handler = get_dynamic_handler()
                RegisterNetEvent(stale_name, handler)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "outer:event");
        assert_eq!(model.handlers()[0].parameters[0].name, "outer_value");
    }

    #[test]
    fn resolves_registration_aliases_and_invalidates_reassigned_aliases() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register = lib.callback.register
                register('alias:callback', function(source, amount) end)
                register = get_dynamic_registration()
                register('stale:callback', function(source, amount) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "alias:callback");
        assert_eq!(model.handlers()[0].kind, HandlerKind::Callback);
        assert_eq!(
            model.handlers()[0].parameters[1].trust,
            ParameterTrust::ClientControlled
        );
    }

    #[test]
    fn resolves_a_local_alias_and_handler_initialized_after_declaration() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register
                local handler
                register = RegisterNetEvent
                handler = function(amount) end
                register('late:init', handler)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "late:init");
        assert_eq!(model.handlers()[0].parameters[0].name, "amount");
    }

    #[test]
    fn ignores_locally_shadowed_registration_apis() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local RegisterNetEvent
                local AddEventHandler = function() end
                local lib = {}
                local QBCore = {}

                RegisterNetEvent('shadowed:net', function(value) end)
                AddEventHandler('shadowed:handler', function(value) end)
                lib.callback.register('shadowed:ox', function(source, value) end)
                QBCore.Functions.CreateCallback('shadowed:qb', function(source, cb, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert!(model.local_handlers().is_empty());
    }

    #[test]
    fn registration_aliases_require_unshadowed_native_roots() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local RegisterNetEvent = function() end
                local lib = {}
                local QBCore = {}
                local AddEventHandler = function() end
                local net = RegisterNetEvent
                local ox = lib.callback.register
                local qb = QBCore.Functions.CreateCallback
                local handler = AddEventHandler
                net('fake:net', function(value) end)
                ox('fake:ox', function(source, value) end)
                qb('fake:qb', function(source, cb, value) end)
                handler('fake:handler', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert!(model.local_handlers().is_empty());
    }

    #[test]
    fn uninitialized_local_callback_root_blocks_alias_provenance() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local lib
                local register = lib.callback.register
                register('fake:nil-root', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn local_declaration_rhs_resolves_before_new_locals_take_scope() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local lib, register = {}, lib.callback.register
                register('real:prior-global', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:prior-global");
        assert_eq!(model.handlers()[0].kind, HandlerKind::Callback);
    }

    #[test]
    fn parallel_assignment_preserves_prior_registration_alias_value() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register = RegisterNetEvent
                local previous
                register, previous = function() end, register
                previous('real:parallel', function(value) end)
                register('fake:parallel', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:parallel");
    }

    #[test]
    fn local_initializer_calls_run_before_the_new_binding_enters_scope() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local RegisterNetEvent = (function()
                    RegisterNetEvent('real:local-rhs', function(value) end)
                    return function() end
                end)()
                RegisterNetEvent('fake:after-rhs', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:local-rhs");
    }

    #[test]
    fn assignment_rhs_calls_run_before_the_old_binding_is_replaced() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent = (function()
                    RegisterNetEvent('real:assignment-rhs', function(value) end)
                    return function() end
                end)()
                RegisterNetEvent('fake:after-assignment', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:assignment-rhs");
    }

    #[test]
    fn aliases_capture_unshadowed_natives_before_later_shadowing() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register = RegisterNetEvent
                local callback = lib.callback.register
                do
                    local RegisterNetEvent = function() end
                    local lib = {}
                    register('real:net', function(value) end)
                    callback('real:callback', function(source, value) end)
                end
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 2);
        assert_eq!(model.handlers()[0].event_name, "real:net");
        assert_eq!(model.handlers()[1].event_name, "real:callback");
        assert_eq!(model.handlers()[1].kind, HandlerKind::Callback);
    }

    #[test]
    fn registration_in_a_called_local_function_is_reachable() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function initialize()
                    RegisterNetEvent('called:registration', function(value) end)
                end
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "called:registration");
    }

    #[test]
    fn nine_deep_static_local_chain_reaches_registration() {
        let mut source = String::from(
            "local function f9() RegisterNetEvent('deep:chain', function(value) end) end\n",
        );
        for index in (1..9).rev() {
            source.push_str(&format!("local function f{index}() f{}() end\n", index + 1));
        }
        source.push_str("f1()\n");
        let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn nested_same_named_functions_are_distinct_call_targets() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function initialize()
                    local function initialize()
                        RegisterNetEvent('real:nested-name', function(value) end)
                    end
                    initialize()
                end
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:nested-name");
    }

    #[test]
    fn statically_known_call_arguments_bind_local_parameters() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function initialize(name, register, handler)
                    register(name, handler)
                end
                initialize('real:parameters', RegisterNetEvent, function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:parameters");
        assert_eq!(model.handlers()[0].parameters[0].name, "value");
    }

    #[test]
    fn repeated_static_calls_respect_the_model_work_budget() {
        let mut source = String::from(
            "local function initialize() RegisterNetEvent('bounded:work', function(value) end) end\n",
        );
        source.push_str(&"initialize()\n".repeat(6_000));
        let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);
        let model = super::model::EventModel::from_resource(&resource);

        assert!(!model.handlers().is_empty());
        assert!(model.handlers().len() < 6_000);
    }

    #[test]
    fn exhausted_budget_reports_incomplete_analysis_without_local_only_claim() {
        let mut source = String::from("AddEventHandler('late:event', function(value) end)\n");
        source.push_str(&"local ignored = 1\n".repeat(10_100));
        source.push_str("RegisterNetEvent('late:event')\n");
        let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.incomplete_path().is_some());
        assert_eq!(model.local_handlers().len(), 1);
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].message.contains("[analysis-incomplete]"));
        assert!(!findings[0].message.contains("local-only"));
        assert_eq!(
            findings[0].location.path,
            PathBuf::from("fixture/server/events.lua")
        );
    }

    #[test]
    fn complete_model_does_not_report_incomplete_analysis() {
        let resource = resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('safe:event', function(value) end)",
            ExecutionSide::Server,
        );

        assert!(
            super::model::EventModel::from_resource(&resource)
                .incomplete_path()
                .is_none()
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn exhausted_budget_between_loop_iterations_reports_incomplete_analysis() {
        let mut source = "local ignored = 1\n".repeat(9_997);
        source.push_str(
            "for index = 1, 2 do\n  state = index\n  RegisterNetEvent('loop:event', function(value) end)\nend\n",
        );
        let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);

        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].message.contains("[analysis-incomplete]"));
    }

    #[test]
    fn exhausted_local_call_depth_reports_incomplete_analysis() {
        let mut source = String::from(
            "local function f17() RegisterNetEvent('deep:event', function(value) end) end\n",
        );
        for index in (1..17).rev() {
            source.push_str(&format!("local function f{index}() f{}() end\n", index + 1));
        }
        source.push_str("f1()\n");
        let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);

        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].message.contains("[analysis-incomplete]"));
    }

    #[test]
    fn a_local_call_uses_its_callee_before_body_reassignment() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register
                register = function()
                    register = RegisterNetEvent
                end
                register('fake:current', function(value) end)
                register('real:next', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:next");
    }

    #[test]
    fn called_local_function_uses_its_definition_scope() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function initialize()
                    RegisterNetEvent('real:closure', function(value) end)
                end
                do
                    local RegisterNetEvent = function() end
                    initialize()
                end
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:closure");
    }

    #[test]
    fn called_local_function_does_not_see_later_local_api_binding() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function initialize()
                    RegisterNetEvent('real:before-local', function(value) end)
                end
                local RegisterNetEvent = function() end
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:before-local");
    }

    #[test]
    fn shadowed_thread_api_does_not_make_a_callback_reachable() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local CreateThread = function() end
                CreateThread(function()
                    RegisterNetEvent('fake:thread', function(value) end)
                end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn global_reassignment_invalidates_native_registration_provenance() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent = function() end
                AddEventHandler = function() end
                lib = {}
                QBCore = {}
                RegisterNetEvent('fake:net', function(value) end)
                AddEventHandler('fake:handler', function(value) end)
                lib.callback.register('fake:ox', function(source, value) end)
                QBCore.Functions.CreateCallback('fake:qb', function(source, cb, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert!(model.local_handlers().is_empty());
    }

    #[test]
    fn global_function_declaration_shadows_native_registration() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                function RegisterNetEvent() end
                RegisterNetEvent('fake:declaration', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn called_local_function_sees_later_global_api_reassignment() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function initialize()
                    RegisterNetEvent('fake:late-global', function(value) end)
                end
                RegisterNetEvent = function() end
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn escaped_closure_with_shadowed_native_is_not_attributed_to_native() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local initialize
                do
                    local RegisterNetEvent = function() end
                    initialize = function()
                        RegisterNetEvent('fake:escaped', function(value) end)
                    end
                end
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn escaped_closure_preserves_its_captured_registration_alias() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local initialize
                do
                    local register = RegisterNetEvent
                    initialize = function()
                        register('real:escaped', function(value) end)
                    end
                end
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:escaped");
    }

    #[test]
    fn escaped_closure_sees_captured_reassignment_before_scope_exit() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local initialize
                do
                    local register = RegisterNetEvent
                    initialize = function()
                        register('fake:escaped-reassigned', function(value) end)
                    end
                    register = function() end
                end
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn escaped_closure_updates_captured_binding_between_calls() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local initialize
                do
                    local register = RegisterNetEvent
                    initialize = function()
                        register('real:first-call', function(value) end)
                        register = function() end
                    end
                end
                initialize()
                initialize()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:first-call");
    }

    #[test]
    fn callback_field_replacement_invalidates_later_direct_and_alias_calls() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local captured = lib.callback.register
                lib.callback.register = function() end
                lib.callback.register('fake:direct', function(source, value) end)
                local later = lib.callback.register
                later('fake:alias', function(source, value) end)
                captured('real:captured', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:captured");
    }

    #[test]
    fn callback_parent_field_and_declaration_invalidate_native_target() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                QBCore.Functions = {}
                QBCore.Functions.CreateCallback('fake:parent', function(source, cb, value) end)
                function lib.callback.register() end
                lib.callback.register('fake:declaration', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn field_write_on_shadowed_table_does_not_replace_global_native() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                do
                    local lib = { callback = {} }
                    lib.callback.register = function() end
                end
                lib.callback.register('real:global-ox', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:global-ox");
    }

    #[test]
    fn constant_bracket_and_global_environment_writes_invalidate_natives() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                lib.callback['register'] = function() end
                _G.RegisterNetEvent = function() end
                lib.callback.register('fake:bracket', function(source, value) end)
                RegisterNetEvent('fake:global-env', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn constant_bracket_registration_calls_keep_callback_provenance() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                lib.callback['register']('real:bracket-call', function(source, value) end)
                local register = lib.callback['register']
                register('real:bracket-alias', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 2);
        assert!(
            model
                .handlers()
                .iter()
                .all(|handler| handler.kind == HandlerKind::Callback)
        );
    }

    #[test]
    fn locally_constant_bracket_key_resolves_callback_call_and_alias() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local method = 'register'
                lib.callback[method]('real:computed-call', function(source, value) end)
                local callback = lib.callback[method]
                callback('real:computed-alias', function(source, value) end)
                local copied_method = method
                lib.callback[copied_method]('real:copied-key', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 3);
    }

    #[test]
    fn shadowed_computed_key_does_not_resolve_to_native_callback() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local method = 'register'
                do
                    local method = 'other'
                    lib.callback[method]('fake:computed-shadow', function(source, value) end)
                end
                lib.callback[method]('real:computed-outer', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:computed-outer");
    }

    #[test]
    fn table_alias_write_invalidates_the_original_callback_field() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local callback_api = lib.callback
                callback_api.register = function() end
                lib.callback.register('fake:table-alias', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn computed_key_write_to_callback_table_invalidates_native_provenance() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local key = 'register'
                lib.callback[key] = function() end
                lib.callback.register('fake:computed-write', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn computed_key_write_on_shadowed_table_does_not_invalidate_global_native() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                do
                    local lib = { callback = {} }
                    local key = 'register'
                    lib.callback[key] = function() end
                end
                lib.callback.register('real:computed-shadow', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn known_distinct_computed_key_preserves_callback_native() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local key = 'other'
                lib.callback[key] = function() end
                lib.callback.register('real:distinct-key', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn unknown_global_environment_key_invalidates_native_provenance() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                _G[runtime_key] = function() end
                RegisterNetEvent('fake:unknown-global', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn immediately_invoked_function_registration_is_reachable() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                (function()
                    RegisterNetEvent('real:iife', function(value) end)
                end)()
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:iife");
    }

    #[test]
    fn does_not_apply_mutations_from_an_unreachable_local_function() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local event_name = 'reachable:event'
                local handler = function(value) end
                local function initialize_later()
                    event_name = get_dynamic_event_name()
                    handler = get_dynamic_handler()
                end
                RegisterNetEvent(event_name, handler)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "reachable:event");
        assert_eq!(model.handlers()[0].parameters[0].name, "value");
    }

    #[test]
    fn ignores_registration_inside_a_local_function_that_is_not_immediately_executed() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function initialize_later()
                    RegisterNetEvent('unreachable:registration', function(value) end)
                    CreateThread(function()
                        RegisterNetEvent('also-unreachable:registration', function(value) end)
                    end)
                end
                CreateThread(function()
                    RegisterNetEvent('eager:registration', function(value) end)
                end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "eager:registration");
    }

    #[test]
    fn mutually_exclusive_registration_and_handler_are_not_linked() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if use_network then
                    RegisterNetEvent('exclusive:event')
                else
                    AddEventHandler('exclusive:event', function(value) end)
                end
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert_eq!(model.local_handlers().len(), 1);
    }

    #[test]
    fn statically_false_registration_does_not_expose_a_split_handler() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if false then
                    RegisterNetEvent('false:event')
                end
                AddEventHandler('false:event', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert_eq!(model.local_handlers().len(), 1);
    }

    #[test]
    fn registration_before_top_level_branch_return_does_not_expose_later_handler() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if stop_after_registration then
                    RegisterNetEvent('return:event')
                    return
                end
                AddEventHandler('return:event', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert_eq!(model.local_handlers().len(), 1);
    }

    #[test]
    fn registration_before_nested_return_does_not_expose_later_handler() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if enabled then
                    if ready then
                        RegisterNetEvent('nested:return')
                        return
                    end
                end
                AddEventHandler('nested:return', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert_eq!(model.local_handlers().len(), 1);
    }

    #[test]
    fn returned_branch_does_not_change_later_registration_provenance() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if stop then
                    RegisterNetEvent = function() end
                    return
                end
                RegisterNetEvent('reachable:after-return', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "reachable:after-return");
    }

    #[test]
    fn registration_before_all_nested_return_paths_is_local_only_later() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if enabled then
                    RegisterNetEvent('all:return')
                    if ready then return else return end
                end
                AddEventHandler('all:return', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert_eq!(model.local_handlers().len(), 1);
    }

    #[test]
    fn return_inside_called_function_does_not_stop_caller_registration() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function stop_here() return end
                stop_here()
                RegisterNetEvent('caller:continues', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn repeat_condition_uses_locals_from_its_body() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                repeat
                    local RegisterNetEvent = function() end
                until RegisterNetEvent('fake:repeat')
                repeat
                    local register = RegisterNetEvent
                until register('real:repeat', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:repeat");
    }

    #[test]
    fn branch_alias_writes_join_without_source_order_bias() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register = RegisterNetEvent
                if replace then
                    register = function() end
                else
                    register = RegisterNetEvent
                end
                register('uncertain:event', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn conditional_callback_field_replacement_leaves_native_path_possible() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if replace then lib.callback.register = function() end end
                lib.callback.register('possible:callback', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "possible:callback");
    }

    #[test]
    fn callback_field_replaced_on_all_paths_stays_non_native() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if replace then
                    lib.callback.register = function() end
                else
                    lib.callback.register = function() end
                end
                lib.callback.register('fake:all-paths', function(source, value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn conditional_global_replacement_leaves_native_path_possible() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if replace then RegisterNetEvent = function() end end
                RegisterNetEvent('possible:network', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn global_replaced_on_all_paths_stays_non_native() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if replace then
                    RegisterNetEvent = function() end
                else
                    RegisterNetEvent = function() end
                end
                RegisterNetEvent('fake:global-all-paths', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn statically_empty_loops_do_not_register_network_events() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                while false do
                    RegisterNetEvent('while:event')
                end
                for index = 2, 1 do
                    RegisterNetEvent('for:event')
                end
                AddEventHandler('while:event', function(value) end)
                AddEventHandler('for:event', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert_eq!(model.local_handlers().len(), 2);
    }

    #[test]
    fn literal_infinite_loops_without_break_make_later_registration_unreachable() {
        for source in [
            "while true do end\nRegisterNetEvent('unreachable:while', function(value) end)",
            "repeat until false\nRegisterNetEvent('unreachable:repeat', function(value) end)",
        ] {
            let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
            let model = super::model::EventModel::from_resource(&resource);
            assert!(model.handlers().is_empty());
        }
    }

    #[test]
    fn break_allows_code_after_a_literal_infinite_loop() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                while true do break end
                RegisterNetEvent('reachable:after-break', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn called_local_function_with_literal_infinite_loop_does_not_return() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function never_returns()
                    while true do end
                end
                never_returns()
                RegisterNetEvent('unreachable:caller', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn scheduled_infinite_loop_does_not_block_top_level_registration() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                CreateThread(function() while true do end end)
                RegisterNetEvent('reachable:after-thread', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn possible_return_from_literal_loop_keeps_caller_reachable() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function maybe_returns()
                    while true do
                        if escape then return end
                    end
                end
                maybe_returns()
                RegisterNetEvent('possible:after-loop', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn numeric_loop_with_unknown_negative_step_may_register() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local step = -1
                for index = 2, 1, step do
                    RegisterNetEvent('dynamic:step', function(value) end)
                end
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "dynamic:step");
    }

    #[test]
    fn numeric_loop_with_literal_negative_step_is_empty_in_opposite_direction() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                for index = 1, 2, -1 do
                    RegisterNetEvent('empty:negative-step')
                end
                AddEventHandler('empty:negative-step', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
        assert_eq!(model.local_handlers().len(), 1);
    }

    #[test]
    fn second_numeric_iteration_uses_alias_bound_by_first() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register = function() end
                for index = 1, 2 do
                    register('second:iteration', function(value) end)
                    register = RegisterNetEvent
                end
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "second:iteration");
    }

    #[test]
    fn break_prevents_a_second_numeric_iteration() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local register = function() end
                for index = 1, 2 do
                    register('fake:after-break', function(value) end)
                    register = RegisterNetEvent
                    break
                end
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn repeated_numeric_iterations_do_not_duplicate_one_registration_site() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                for index = 1, 3 do
                    RegisterNetEvent('one:site', function(value) end)
                end
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn a_conditional_registration_can_expose_a_later_handler() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                if enabled then RegisterNetEvent('maybe:event') end
                AddEventHandler('maybe:event', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert!(model.local_handlers().is_empty());
    }

    #[test]
    fn evaluated_if_condition_can_register_an_event() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function register()
                    RegisterNetEvent('condition:event')
                    return true
                end
                if register() then end
                AddEventHandler('condition:event', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn evaluated_for_bound_can_register_an_event() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function register()
                    RegisterNetEvent('bound:event')
                    return 2
                end
                for index = register(), 1 do end
                AddEventHandler('bound:event', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
    }

    #[test]
    fn local_callee_runs_after_argument_side_effects() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function replace_native()
                    RegisterNetEvent = function() end
                end
                local function call_native(ignored)
                    RegisterNetEvent('not:native', function(value) end)
                end
                call_native(replace_native())
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
    }

    #[test]
    fn loop_variable_shadows_registration_native_inside_body() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                for RegisterNetEvent in pairs({ 1 }) do
                    RegisterNetEvent('fake:loop-variable', function(value) end)
                end
                RegisterNetEvent('real:outside-loop', function(value) end)
            "#,
            ExecutionSide::Server,
        );
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:outside-loop");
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
    fn cross_file_global_alias_uses_manifest_script_order() {
        let root = PathBuf::from("fixture");
        let manifest = ResourceManifest::new(
            root.clone(),
            root.join("fxmanifest.lua"),
            parse_source("server_scripts { 'server/first.lua', 'server/second.lua' }")
                .expect("test manifest should parse")
                .ast,
        );
        let resource = Resource::new(
            root.clone(),
            vec![
                source_file(
                    &root,
                    "server/second.lua",
                    "register('real:cross-file-alias', function(value) end)",
                ),
                source_file(&root, "server/first.lua", "register = RegisterNetEvent"),
            ],
        )
        .with_manifests(vec![manifest]);
        let model = super::model::EventModel::from_resource(&resource);

        assert_eq!(model.handlers().len(), 1);
        assert_eq!(model.handlers()[0].event_name, "real:cross-file-alias");
    }

    #[test]
    fn cross_file_native_replacement_invalidates_later_direct_call() {
        let root = PathBuf::from("fixture");
        let manifest = ResourceManifest::new(
            root.clone(),
            root.join("fxmanifest.lua"),
            parse_source("server_scripts { 'server/first.lua', 'server/second.lua' }")
                .expect("test manifest should parse")
                .ast,
        );
        let resource = Resource::new(
            root.clone(),
            vec![
                source_file(
                    &root,
                    "server/second.lua",
                    "lib.callback.register('fake:cross-file', function(source, value) end)",
                ),
                source_file(
                    &root,
                    "server/first.lua",
                    "lib.callback.register = function() end",
                ),
            ],
        )
        .with_manifests(vec![manifest]);
        let model = super::model::EventModel::from_resource(&resource);

        assert!(model.handlers().is_empty());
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
    fn server_player_money_method_reports_client_amount_but_not_unrelated_wallet() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('player-money', function(amount)
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player then return end
                    player.Functions.AddMoney('cash', amount)
                end)
                RegisterNetEvent('unrelated-wallet', function(amount)
                    local wallet = {}
                    wallet.Functions = { AddMoney = function() end }
                    wallet.Functions.AddMoney('cash', amount)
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

    #[test]
    fn finds_sql_sink_in_an_initializer_but_not_parameterized_query_data() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('unsafe', function(plate)
                    local rows = MySQL.query.await('SELECT ' .. plate)
                end)
                RegisterNetEvent('safe', function(plate)
                    local rows = MySQL.query.await('SELECT ?', { plate })
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 3);
        assert!(findings[0].message.contains("[sqli]"));
    }

    #[test]
    fn client_selected_remove_money_amount_has_high_severity() {
        let resource = resource_with_source(
            "server/events.lua",
            "RegisterNetEvent('fee', function(amount) exports.qbx_core:RemoveMoney(source, 'cash', amount) end)",
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, crate::analysis::Severity::High);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
    }

    #[test]
    fn inner_local_shadow_does_not_clear_client_value_after_scope() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('shadow', function(amount)
                    do local amount = 100 end
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
    }

    #[test]
    fn mutually_exclusive_branch_assignment_keeps_possible_client_value() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('branch', function(amount, useAmount)
                    local payout
                    if useAmount then payout = amount else payout = 100 end
                    exports.qbx_core:AddMoney(source, 'cash', payout)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
    }

    #[test]
    fn client_selected_item_to_remove_is_not_an_inventory_grant() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('remove', function(item)
                    exports.ox_inventory:RemoveItem(source, item, 1)
                end)
                RegisterNetEvent('add', function(item)
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 6);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
    }

    #[test]
    fn table_field_facts_do_not_contaminate_sibling_fields() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('fields', function(amount)
                    local payout = { unsafe = amount, safe = 50 }
                    exports.qbx_core:AddMoney(source, 'cash', payout.safe)
                    exports.qbx_core:AddMoney(source, 'cash', payout.unsafe)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 5);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
    }

    #[test]
    fn table_fields_from_an_inner_local_do_not_escape_its_scope() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('table-shadow', function(amount)
                    local payout = { cash = 50 }
                    do
                        local payout = { cash = amount }
                        exports.qbx_core:AddMoney(source, 'cash', payout.cash)
                    end
                    exports.qbx_core:AddMoney(source, 'cash', payout.cash)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 6);
    }

    #[test]
    fn statically_unreachable_flow_does_not_report_a_sink() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('unreachable', function(amount)
                    if false then exports.qbx_core:AddMoney(source, 'cash', amount) end
                    while false do exports.qbx_core:AddMoney(source, 'cash', amount) end
                    for index = 1, 0 do exports.qbx_core:AddMoney(source, 'cash', amount) end
                end)
                RegisterNetEvent('reachable', function(amount)
                    if true then exports.qbx_core:AddMoney(source, 'cash', amount) end
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 8);
    }

    #[test]
    fn optional_loop_assignment_cannot_clear_client_taint() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('optional', function(amount, repeatIt)
                    local payout = amount
                    while repeatIt do payout = 100 end
                    exports.qbx_core:AddMoney(source, 'cash', payout)
                end)
                RegisterNetEvent('certain', function(amount)
                    local payout = amount
                    for index = 1, 1 do payout = 100 end
                    exports.qbx_core:AddMoney(source, 'cash', payout)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 5);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
    }

    #[test]
    fn numeric_loop_index_shadows_client_parameter_only_in_its_body() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('loop-shadow', function(index)
                    for index = 1, 1 do
                        exports.qbx_core:AddMoney(source, 'cash', index)
                    end
                    exports.qbx_core:AddMoney(source, 'cash', index)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 6);
    }

    #[test]
    fn unrelated_methods_named_like_framework_sinks_are_ignored() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('custom-methods', function(value)
                    local wallet = {}
                    wallet:AddMoney(source, 'cash', value)
                    wallet:AddItem(source, value, 1)
                    exports.qbx_core:AddMoney(source, 'cash', value)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 6);
    }

    #[test]
    fn locally_shadowed_sink_roots_are_not_reported_as_native_calls() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('shadowed', function(command, amount)
                    do
                        local ExecuteCommand = function() end
                        local exports = { qbx_core = { AddMoney = function() end } }
                        ExecuteCommand(command)
                        exports.qbx_core:AddMoney(source, 'cash', amount)
                    end
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 9);
        assert!(findings[0].message.contains("[client-controlled-command]"));
    }

    #[test]
    fn globally_replaced_sink_targets_are_not_reported_as_native_calls() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('replaced', function(target, command, url, path, content)
                    DropPlayer = function() end
                    DropPlayer(target)
                    ExecuteCommand = function() end
                    ExecuteCommand(command)
                    PerformHttpRequest = function() end
                    PerformHttpRequest(url)
                    SaveResourceFile = function() end
                    SaveResourceFile('resource', path, content)
                    MySQL.query.await = function() end
                    MySQL.query.await('SELECT ' .. command)
                    exports.qbx_core.AddMoney = function() end
                    exports.qbx_core:AddMoney(source, 'cash', target)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn sink_replacement_must_cover_every_continuing_path() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('sometimes-replaced', function(flag, command)
                    if flag then ExecuteCommand = function() end end
                    ExecuteCommand(command)
                end)
                RegisterNetEvent('always-replaced', function(flag, command)
                    if flag then
                        ExecuteCommand = function() end
                    else
                        ExecuteCommand = function() end
                    end
                    ExecuteCommand(command)
                end)
                RegisterNetEvent('returning-replacement', function(flag, command)
                    if flag then ExecuteCommand = function() end return end
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("client-controlled-command"))
        );
    }

    #[test]
    fn replacement_of_parent_or_child_on_each_path_removes_native_sink_provenance() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('replaced-sql', function(flag, fragment)
                    if flag then
                        MySQL = { query = { await = function() end } }
                    else
                        MySQL.query.await = function() end
                    end
                    MySQL.query.await('SELECT ' .. fragment)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn unshadowed_environment_write_replaces_a_global_sink() {
        let replaced = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('env-replaced', function(command)
                    _G.ExecuteCommand = function() end
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&replaced).is_empty());

        let shadowed = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('env-shadowed', function(command)
                    local _G = {}
                    _G.ExecuteCommand = function() end
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&shadowed);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("client-controlled-command"));
    }

    #[test]
    fn assignment_that_may_preserve_a_native_sink_stays_reportable() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('native-still-possible', function(command)
                    ExecuteCommand = ExecuteCommand
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("client-controlled-command"));
    }

    #[test]
    fn restoring_an_original_sink_alias_makes_it_reportable_again() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('restored', function(command)
                    local originalCommand = ExecuteCommand
                    local originalSql = MySQL.query.await
                    ExecuteCommand = function() end
                    MySQL.query.await = function() end
                    ExecuteCommand = originalCommand
                    MySQL.query.await = originalSql
                    ExecuteCommand(command)
                    MySQL.query.await('SELECT ' .. command)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("client-controlled-command"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[sqli]"))
        );
    }

    #[test]
    fn local_helper_sink_replacement_reaches_the_calling_handler() {
        let replaced = resource_with_source(
            "server/events.lua",
            r#"
                local function replaceCommand()
                    ExecuteCommand = function() end
                end
                RegisterNetEvent('helper-replacement', function(command)
                    replaceCommand()
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&replaced).is_empty());

        let parameter_shadow = resource_with_source(
            "server/events.lua",
            r#"
                local function replaceParameter(ExecuteCommand)
                    ExecuteCommand = function() end
                end
                RegisterNetEvent('parameter-shadow', function(command)
                    replaceParameter(nil)
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&parameter_shadow);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("client-controlled-command"));
    }

    #[test]
    fn function_declarations_respect_global_replacement_and_local_shadowing() {
        let global = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('global-function', function(command)
                    function ExecuteCommand() end
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&global).is_empty());

        let local = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('local-function', function(command)
                    local function ExecuteCommand() end
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&local).is_empty());
    }

    #[test]
    fn replacing_a_server_player_method_removes_its_sink_identity() {
        let replaced = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('replaced-player-method', function(amount)
                    local player = exports.qbx_core:GetPlayer(source)
                    player.Functions.AddMoney = function() end
                    player.Functions.AddMoney('cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&replaced).is_empty());

        let native = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('native-player-method', function(amount)
                    local player = exports.qbx_core:GetPlayer(source)
                    player.Functions.AddMoney('cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&native);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("client-value-to-sink"));
    }

    #[test]
    fn player_method_replacement_respects_branches_and_local_lifetimes() {
        let conditional = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('conditional-player-method', function(amount, replace)
                    local player = exports.qbx_core:GetPlayer(source)
                    if replace then
                        player.Functions.AddMoney = function() end
                    end
                    player.Functions.AddMoney('cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert_eq!(InsecureNetworkEventRule.analyze(&conditional).len(), 1);

        let shadowed = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('shadowed-player-method', function(amount)
                    local player = exports.qbx_core:GetPlayer(source)
                    do
                        local player = exports.qbx_core:GetPlayer(source)
                        player.Functions.AddMoney = function() end
                    end
                    player.Functions.AddMoney('cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert_eq!(InsecureNetworkEventRule.analyze(&shadowed).len(), 1);

        let rebound = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('rebound-player-method', function(amount)
                    local player = exports.qbx_core:GetPlayer(source)
                    player.Functions.AddMoney = function() end
                    player = exports.qbx_core:GetPlayer(source)
                    player.Functions.AddMoney('cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert_eq!(InsecureNetworkEventRule.analyze(&rebound).len(), 1);
    }

    #[test]
    fn caller_local_replacement_does_not_shadow_helper_parameter() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function pay(player, amount)
                    player.Functions.AddMoney('cash', amount)
                end
                RegisterNetEvent('helper-player-method', function(amount)
                    local player = exports.qbx_core:GetPlayer(source)
                    player.Functions.AddMoney = function() end
                    local other = exports.qbx_core:GetPlayer(source)
                    pay(other, amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("client-value-to-sink"));

        let preserved = resource_with_source(
            "server/events.lua",
            r#"
                local function unrelated() end
                RegisterNetEvent('preserved-player-method', function(amount)
                    local player = exports.qbx_core:GetPlayer(source)
                    player.Functions.AddMoney = function() end
                    unrelated()
                    player.Functions.AddMoney('cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&preserved).is_empty());

        let global_before_shadow = resource_with_source(
            "server/events.lua",
            r#"
                local function run(command)
                    ExecuteCommand(command)
                end
                RegisterNetEvent('global-before-shadow', function(command)
                    ExecuteCommand = function() end
                    local ExecuteCommand = function() end
                    run(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(
            InsecureNetworkEventRule
                .analyze(&global_before_shadow)
                .is_empty()
        );

        let helper_replaces_global = resource_with_source(
            "server/events.lua",
            r#"
                local function replaceGlobal()
                    ExecuteCommand = function() end
                end
                RegisterNetEvent('helper-replaces-global', function(command)
                    do
                        local ExecuteCommand = function() end
                        replaceGlobal()
                    end
                    ExecuteCommand(command)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(
            InsecureNetworkEventRule
                .analyze(&helper_replaces_global)
                .is_empty()
        );
    }

    #[test]
    fn a_handler_parameter_can_shadow_a_visible_helper() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function pay(amount)
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end
                RegisterNetEvent('shadowed-helper', function(pay, amount)
                    pay(amount)
                end)
                RegisterNetEvent('real-helper', function(amount)
                    pay(amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
    }

    #[test]
    fn accepts_server_job_or_ace_guards_for_protected_inventory() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('job', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player or player.PlayerData.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('ace', function()
                    if not IsPlayerAceAllowed(source, 'fxsec.weapon') then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
            ExecutionSide::Server,
        );

        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn distinguishes_client_guards_and_unprotected_fixed_rewards() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('bad-guard', function(data)
                    if data.isPolice then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('reward', function()
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );

        let findings = InsecureNetworkEventRule.analyze(&resource);

        assert!(findings.iter().any(|finding| {
            finding.severity == crate::analysis::Severity::High
                && finding.message.contains("[guard-on-client-data]")
        }));
        assert!(findings.iter().any(|finding| {
            finding.severity == crate::analysis::Severity::Medium
                && finding.message.contains("[unguarded-reward]")
        }));
    }

    #[test]
    fn accepts_distance_and_cooldown_and_follows_static_local_helpers() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local function pay(target, amount)
                    exports.qbx_core:AddMoney(target, 'cash', amount)
                end
                RegisterNetEvent('guarded', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5.0 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
                RegisterNetEvent('helper', function(amount)
                    pay(source, amount)
                end)
            "#,
            ExecutionSide::Server,
        );

        let findings = InsecureNetworkEventRule.analyze(&resource);

        assert!(
            !findings
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );
        assert!(findings.iter().any(|finding| {
            finding.severity == crate::analysis::Severity::Critical
                && finding.message.contains("[client-value-to-sink]")
        }));
    }

    #[test]
    fn reduces_a_range_limited_client_reward_to_medium_without_trusting_it() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('bounded', function(amount)
                    if type(amount) ~= 'number' or amount < 1 or amount > 100 then return end
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );

        let findings = InsecureNetworkEventRule.analyze(&resource);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Medium);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
    }

    #[test]
    fn returning_from_the_authorized_branch_does_not_protect_the_sink() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('inverted', function()
                    if IsPlayerAceAllowed(source, 'weapon') then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[missing-authorization]"));
    }

    #[test]
    fn ace_check_on_client_chosen_identity_is_not_authorization() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('wrong-identity', function(target)
                    if IsPlayerAceAllowed(target, 'weapon') then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[guard-on-client-data]"));
    }

    #[test]
    fn server_coordinate_alias_and_cooldown_protect_fixed_reward() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('delivery', function()
                    local src = source
                    local coords = GetEntityCoords(GetPlayerPed(src))
                    if #(coords - Config.zone) > 5.0 then return end
                    if cooldowns[src] > GetGameTimer() then return end
                    cooldowns[src] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(src, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn a_single_client_amount_limit_does_not_reduce_sink_severity() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('weak-range', function(amount)
                    if amount > 100 then return end
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
    }

    #[test]
    fn unknown_player_job_and_unknown_ace_identity_do_not_authorize() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('unknown-job', function()
                    if mystery.PlayerData.job.name == 'police' then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('unknown-ace', function()
                    if IsPlayerAceAllowed(mystery, 'weapon') then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn authorized_else_arm_is_protected_but_denied_else_arm_is_not() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('allowed-else', function()
                    if not IsPlayerAceAllowed(source, 'weapon') then
                        return
                    else
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('denied-else', function()
                    if IsPlayerAceAllowed(source, 'weapon') then
                        return
                    else
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 13);
        assert!(findings[0].message.contains("[missing-authorization]"));
    }

    #[test]
    fn server_price_lookup_and_own_item_removal_are_clean() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('sell', function(item)
                    local src = source
                    local price = Config.prices[item]
                    if not price then return end
                    if not exports.ox_inventory:RemoveItem(src, item, 1) then return end
                    exports.qbx_core:AddMoney(src, 'cash', price)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn cooldown_check_without_a_prior_update_does_not_protect_reward() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('missing-update', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5.0 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[unguarded-reward]"));
    }

    #[test]
    fn updating_a_different_table_does_not_complete_the_cooldown() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('wrong-update', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5.0 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    unrelated[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[unguarded-reward]"));
    }

    #[test]
    fn shadowed_guard_apis_do_not_protect_sensitive_sinks() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('fake-ace', function()
                    local IsPlayerAceAllowed = function() return true end
                    if not IsPlayerAceAllowed(source, 'weapon') then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('fake-timer', function()
                    local GetGameTimer = function() return 0 end
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5.0 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[missing-authorization]"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn a_verified_shop_purchase_needs_no_ace_privilege() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('catalog-shop', function(item)
                    local src = source
                    local player = exports.qbx_core:GetPlayer(src)
                    if not player then return end
                    local price = Config.prices[item]
                    if not price then return end
                    if not player.Functions.RemoveMoney('cash', price) then return end
                    exports.ox_inventory:AddItem(src, item, 1)
                end)
                RegisterNetEvent('fixed-shop', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player then return end
                    if not player.Functions.RemoveMoney('cash', 100) then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn rewritten_payment_method_does_not_entitle_a_catalog_item() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('fake-payment', function(item)
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player then return end
                    local price = Config.prices[item]
                    if not price then return end
                    player.Functions.RemoveMoney = function() return true end
                    if not player.Functions.RemoveMoney('cash', price) then return end
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[client-value-to-sink]"))
        );
    }

    #[test]
    fn a_client_request_does_not_override_a_verified_shop_payment() {
        let paid = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('paid-request', function(item, requested)
                    if not requested then return end
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player then return end
                    local price = Config.prices[item]
                    if not price then return end
                    if not player.Functions.RemoveMoney('cash', price) then return end
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&paid).is_empty());

        let unpaid = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('unpaid-request', function(item, requested)
                    if not requested then return end
                    local price = Config.prices[item]
                    if not price then return end
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&unpaid);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[client-value-to-sink]"))
        );
    }

    #[test]
    fn globally_reassigned_ace_check_does_not_authorize_a_reward() {
        let clean = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('admin', function()
                    if not IsPlayerAceAllowed(source, 'admin.reward') then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&clean).is_empty());

        let forged = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('forged-admin', function()
                    IsPlayerAceAllowed = function() return true end
                    if not IsPlayerAceAllowed(source, 'admin.reward') then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&forged);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );

        let returning_rebind = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('returning-rebind', function()
                    if Config.skip then
                        IsPlayerAceAllowed = function() return true end
                        return
                    end
                    if not IsPlayerAceAllowed(source, 'admin.reward') then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(
            InsecureNetworkEventRule
                .analyze(&returning_rebind)
                .is_empty()
        );

        let continuing_rebind = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('continuing-rebind', function()
                    if Config.skip then
                        IsPlayerAceAllowed = function() return true end
                    end
                    if not IsPlayerAceAllowed(source, 'admin.reward') then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(
            InsecureNetworkEventRule
                .analyze(&continuing_rebind)
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn globally_reassigned_player_lookup_does_not_prove_job_authorization() {
        let source = r#"
            RegisterNetEvent('job-weapon', function()
                local player = exports.qbx_core:GetPlayer(source)
                if not player or player.PlayerData.job.name ~= 'police' then return end
                exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
            end)
        "#;
        let clean = resource_with_source("server/events.lua", source, ExecutionSide::Server);
        assert!(InsecureNetworkEventRule.analyze(&clean).is_empty());

        let forged = source.replace(
            "local player = exports.qbx_core:GetPlayer(source)",
            "exports.qbx_core.GetPlayer = function() return { PlayerData = { job = { name = 'police' } } } end\n                local player = exports.qbx_core:GetPlayer(source)",
        );
        let resource = resource_with_source("server/events.lua", &forged, ExecutionSide::Server);
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn globally_reassigned_timer_or_coords_do_not_protect_a_reward() {
        let source = r#"
            local cd = {}
            RegisterNetEvent('delivery', function()
                if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                if cd[source] > GetGameTimer() then return end
                cd[source] = GetGameTimer() + 30000
                exports.qbx_core:AddMoney(source, 'cash', Config.reward)
            end)
        "#;
        let clean = resource_with_source("server/events.lua", source, ExecutionSide::Server);
        assert!(InsecureNetworkEventRule.analyze(&clean).is_empty());
        for (original, replacement) in [
            (
                "if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end",
                "GetEntityCoords = function() return Config.zone end\n                if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end",
            ),
            (
                "if cd[source] > GetGameTimer() then return end",
                "GetGameTimer = function() return 0 end\n                if cd[source] > GetGameTimer() then return end",
            ),
        ] {
            let variant = source.replace(original, replacement);
            let resource =
                resource_with_source("server/events.lua", &variant, ExecutionSide::Server);
            let findings = InsecureNetworkEventRule.analyze(&resource);
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.message.contains("[unguarded-reward]"))
            );
        }
    }

    #[test]
    fn catalog_lookup_or_unchecked_payment_does_not_entitle_an_item() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('free', function(item)
                    local price = Config.prices[item]
                    if not price then return end
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
                RegisterNetEvent('unchecked', function(item)
                    local player = exports.qbx_core:GetPlayer(source)
                    local price = Config.prices[item]
                    if not price then return end
                    player.Functions.RemoveMoney('cash', price)
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
                RegisterNetEvent('unlisted', function(item)
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player.Functions.RemoveMoney('cash', 100) then return end
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 3);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[client-value-to-sink]"))
        );
    }

    #[test]
    fn a_payment_does_not_entitle_another_item_or_a_second_grant() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('changed-item', function(item, other)
                    local player = exports.qbx_core:GetPlayer(source)
                    local price = Config.prices[item]
                    if not price then return end
                    if not player.Functions.RemoveMoney('cash', price) then return end
                    exports.ox_inventory:AddItem(source, other, 1)
                end)
                RegisterNetEvent('double-grant', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player.Functions.RemoveMoney('cash', 100) then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[client-value-to-sink]"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn ineffective_boolean_clauses_do_not_prove_privilege_or_reward_guards() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('ace-bypass', function()
                    if IsPlayerAceAllowed(source, 'weapon') or true then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('reward-bypass', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 and false then return end
                    if cooldowns[source] > GetGameTimer() and false then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[missing-authorization]"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn mutually_exclusive_amount_limits_do_not_reduce_severity() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('bad', function(amount)
                    if type(amount) ~= 'number' or (amount < 1 and amount > 100) then return end
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end)
                RegisterNetEvent('good', function(amount)
                    if type(amount) ~= 'number' or amount < 1 or amount > 100 then return end
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
        assert_eq!(findings[1].severity, crate::analysis::Severity::Medium);
    }

    #[test]
    fn forged_catalog_or_ineffective_payment_branch_does_not_authorize_a_purchase() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('forged-catalog', function(item, prices)
                    Config.prices = prices
                    local price = Config.prices[item]
                    if not price then return end
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player.Functions.RemoveMoney('cash', price) then return end
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
                RegisterNetEvent('ineffective-payment', function(item)
                    local player = exports.qbx_core:GetPlayer(source)
                    local price = Config.prices[item]
                    if not price then return end
                    if not player.Functions.RemoveMoney('cash', price) and false then return end
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
                RegisterNetEvent('changed-item', function(item, other)
                    local player = exports.qbx_core:GetPlayer(source)
                    local price = Config.prices[item]
                    if not price then return end
                    if not player.Functions.RemoveMoney('cash', price) then return end
                    item = other
                    exports.ox_inventory:AddItem(source, item, 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 4);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[client-value-to-sink]"))
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.message.contains("money operation"))
                .count(),
            1
        );
    }

    #[test]
    fn reversed_distance_and_cooldown_comparisons_do_not_protect_a_reward() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('backwards', function()
                    if 5 > #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) then return end
                    if GetGameTimer() > cooldowns[source] then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[unguarded-reward]"));
    }

    #[test]
    fn server_configured_rewards_need_a_guard_or_a_verified_sale() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('free-config', function()
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('free-alias', function()
                    local reward = Config.reward
                    exports.qbx_core:AddMoney(source, 'cash', reward)
                end)
                RegisterNetEvent('sale', function(item)
                    local price = Config.prices[item]
                    if not price then return end
                    if not exports.ox_inventory:RemoveItem(source, item, 1) then return end
                    exports.qbx_core:AddMoney(source, 'cash', price)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn an_unchecked_or_unrelated_item_removal_does_not_justify_a_payout() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('free-sale', function(item)
                    local price = Config.prices[item]
                    if not price then return end
                    exports.qbx_core:AddMoney(source, 'cash', price)
                end)
                RegisterNetEvent('ignored-removal', function(item)
                    local price = Config.prices[item]
                    if not price then return end
                    exports.ox_inventory:RemoveItem(source, item, 1)
                    exports.qbx_core:AddMoney(source, 'cash', price)
                end)
                RegisterNetEvent('wrong-item', function(item, other)
                    local price = Config.prices[item]
                    if not price then return end
                    if not exports.ox_inventory:RemoveItem(source, other, 1) then return end
                    exports.qbx_core:AddMoney(source, 'cash', price)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 3);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[unguarded-reward]")
                    || finding.message.contains("[guard-on-client-data]"))
        );
    }

    #[test]
    fn one_verified_item_removal_cannot_justify_two_payouts() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('double-sale', function(item)
                    local price = Config.prices[item]
                    if not price then return end
                    if not exports.ox_inventory:RemoveItem(source, item, 1) then return end
                    exports.qbx_core:AddMoney(source, 'cash', price)
                    exports.qbx_core:AddMoney(source, 'cash', price)
                end)
                RegisterNetEvent('guarded-reward', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 7);
    }

    #[test]
    fn a_cooldown_update_must_match_the_checked_slot_and_extend_the_timer() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('wrong-slot', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns.delivery[source] > GetGameTimer() then return end
                    cooldowns.shop[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
                RegisterNetEvent('expired-update', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() - 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
                RegisterNetEvent('reset-update', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    cooldowns[source] = 0
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
                RegisterNetEvent('valid', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
                RegisterNetEvent('valid-slot', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns.delivery[source] > GetGameTimer() then return end
                    cooldowns.delivery[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', 250)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 3);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn job_membership_alone_does_not_prevent_repeated_rewards() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('job-only', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player or player.PlayerData.job.name ~= 'trucker' then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('job-and-cooldown', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player or player.PlayerData.job.name ~= 'trucker' then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('admin-grant', function()
                    if not IsPlayerAceAllowed(source, 'admin.reward') then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 5);
        assert!(findings[0].message.contains("[unguarded-reward]"));
    }

    #[test]
    fn local_timer_alias_preserves_a_legitimate_cooldown() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local cooldowns = {}
                RegisterNetEvent('collect', function()
                    local src = source
                    local player = exports.qbx_core:GetPlayer(src)
                    if not player or player.PlayerData.job.name ~= 'trucker' then return end
                    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5.0 then return end
                    local now = GetGameTimer()
                    if (cooldowns[src] or 0) > now then return end
                    cooldowns[src] = now + 30000
                    exports.qbx_core:AddMoney(src, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
    }

    #[test]
    fn overwritten_or_shadowed_timer_alias_does_not_prove_a_cooldown() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('overwritten', function(client_time)
                    local now = GetGameTimer()
                    now = client_time
                    if cooldowns[source] > now then return end
                    cooldowns[source] = now + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('shadowed', function()
                    local GetGameTimer = function() return 0 end
                    local now = GetGameTimer()
                    if cooldowns[source] > now then return end
                    cooldowns[source] = now + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[guard-on-client-data]"))
        );
    }

    #[test]
    fn cooldown_storage_recreated_on_each_event_does_not_protect_a_reward() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local persistent = {}
                RegisterNetEvent('local-table', function()
                    local cooldowns = {}
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('rebound-table', function()
                    persistent = {}
                    if persistent[source] > GetGameTimer() then return end
                    persistent[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('persistent-table', function()
                    if persistent[source] > GetGameTimer() then return end
                    persistent[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('shadowed-table', function()
                    do local persistent = {} end
                    if persistent[source] > GetGameTimer() then return end
                    persistent[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn direct_else_branch_preserves_distance_and_cooldown_guard_polarity() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local cooldowns = {}
                RegisterNetEvent('nearby', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then
                        return
                    else
                        if cooldowns[source] > GetGameTimer() then return end
                        cooldowns[source] = GetGameTimer() + 30000
                        exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                    end
                end)
                RegisterNetEvent('far-away', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) < 5 then
                        return
                    else
                        if cooldowns[source] > GetGameTimer() then return end
                        cooldowns[source] = GetGameTimer() + 30000
                        exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                    end
                end)
                RegisterNetEvent('cooldown-else', function()
                    if cooldowns[source] > GetGameTimer() then
                        return
                    else
                        cooldowns[source] = GetGameTimer() + 30000
                        if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                        exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                    end
                end)
                RegisterNetEvent('wrong-cooldown-else', function()
                    if cooldowns[source] < GetGameTimer() then
                        return
                    else
                        cooldowns[source] = GetGameTimer() + 30000
                        if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                        exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                    end
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn a_rewritten_job_field_is_not_authorization() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('real-job', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player or player.PlayerData.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('forged-job', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    player.PlayerData.job.name = 'police'
                    if player.PlayerData.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('forged-parent', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    player.PlayerData.job = { name = 'police' }
                    if player.PlayerData.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn client_predicate_does_not_erase_a_dominating_ace_check() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('both-required', function(client_flag)
                    if IsPlayerAceAllowed(source, 'weapon') and client_flag then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('both-required-return', function(client_flag)
                    if not IsPlayerAceAllowed(source, 'weapon') or not client_flag then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('either-suffices', function(client_flag)
                    if IsPlayerAceAllowed(source, 'weapon') or client_flag then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('client-only-return', function(client_flag)
                    if not client_flag then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[guard-on-client-data]"))
        );
    }

    #[test]
    fn simple_server_reward_arithmetic_still_needs_a_guard() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local cooldowns = {}
                RegisterNetEvent('free-config-math', function()
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward * 2)
                end)
                RegisterNetEvent('free-literal-math', function()
                    exports.qbx_core:AddMoney(source, 'cash', 100 + 50)
                end)
                RegisterNetEvent('guarded-config-math', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward * 2)
                end)
                RegisterNetEvent('client-multiplier', function(multiplier)
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward * multiplier)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 3);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.message.contains("[unguarded-reward]"))
                .count(),
            2
        );
        assert!(findings.iter().any(|finding| {
            finding.message.contains("[client-value-to-sink]")
                && finding.severity == crate::analysis::Severity::Critical
        }));
    }

    #[test]
    fn elseif_paths_inherit_only_preceding_false_conditions() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('authorized-elseif', function(requested)
                    if not IsPlayerAceAllowed(source, 'weapon') then
                        return
                    elseif requested then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('authorized-else', function(requested)
                    if not IsPlayerAceAllowed(source, 'weapon') then
                        return
                    elseif requested then
                        return
                    else
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('bypassed-elseif', function(requested)
                    if IsPlayerAceAllowed(source, 'weapon') then
                        return
                    elseif requested then
                        exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                    end
                end)
                RegisterNetEvent('first-branch-continues', function(requested)
                    if not IsPlayerAceAllowed(source, 'weapon') then
                        local ignored = 1
                    elseif requested then
                        local ignored = 2
                    end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[guard-on-client-data]"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn elseif_shop_requires_successful_payment_before_grant() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('paid-elseif', function(item)
                    local player = exports.qbx_core:GetPlayer(source)
                    local price = Config.prices[item]
                    if not price then
                        return
                    elseif not player.Functions.RemoveMoney('cash', price) then
                        return
                    else
                        exports.ox_inventory:AddItem(source, item, 1)
                    end
                end)
                RegisterNetEvent('unpaid-elseif', function(item)
                    local player = exports.qbx_core:GetPlayer(source)
                    local price = Config.prices[item]
                    if not price then
                        return
                    elseif player.Functions.RemoveMoney('cash', price) then
                        return
                    else
                        exports.ox_inventory:AddItem(source, item, 1)
                    end
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
    }

    #[test]
    fn lua_zero_and_empty_string_are_truthy_for_reachability() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                RegisterNetEvent('zero-return', function()
                    if 0 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('empty-string-return', function()
                    if '' then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('table-return', function()
                    if {} then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('nil-return', function()
                    if nil then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[unguarded-reward]"));
    }

    #[test]
    fn returned_table_reset_does_not_invalidate_continuing_cooldown_path() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local cooldowns = {}
                RegisterNetEvent('reset-and-return', function()
                    if Config.reset then
                        cooldowns = {}
                        return
                    end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('reset-and-continue', function()
                    if Config.reset then
                        cooldowns = {}
                    end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('reset-loop-and-return', function()
                    while Config.reset do
                        cooldowns = {}
                        return
                    end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[unguarded-reward]"));
    }

    #[test]
    fn client_supplied_cooldown_table_does_not_protect_a_reward() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local persistent = {}
                RegisterNetEvent('persistent-cooldown', function()
                    if persistent[source] > GetGameTimer() then return end
                    persistent[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('client-cooldown', function(cooldowns)
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("[guard-on-client-data]"));
    }

    #[test]
    fn client_supplied_distance_target_does_not_protect_a_reward() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local cooldowns = {}
                RegisterNetEvent('server-zone', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('client-zone', function(zone)
                    if #(GetEntityCoords(GetPlayerPed(source)) - zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('mutated-config-zone', function(zone)
                    Config.zone = zone
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[guard-on-client-data]"))
        );
    }

    #[test]
    fn mentioning_server_coords_does_not_prove_a_distance_check() {
        let resource = resource_with_source(
            "server/events.lua",
            r#"
                local cooldowns = {}
                RegisterNetEvent('real-distance', function()
                    local coords = GetEntityCoords(GetPlayerPed(source))
                    if #(coords - Config.zone) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('irrelevant-coords', function()
                    local coords = GetEntityCoords(GetPlayerPed(source))
                    if (coords and 0) > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
                RegisterNetEvent('zeroed-distance', function()
                    local coords = GetEntityCoords(GetPlayerPed(source))
                    if #(coords - Config.zone) * 0 > 5 then return end
                    if cooldowns[source] > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 30000
                    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
                end)
            "#,
            ExecutionSide::Server,
        );
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    fn findings_for(source: &str) -> Vec<Finding> {
        let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
        InsecureNetworkEventRule.analyze(&resource)
    }

    #[test]
    fn esx_job_getter_on_the_source_player_is_authorization() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('getter-job', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if not xPlayer or xPlayer.getJob().name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('getter-job-branch', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.getJob().name == 'police' then
                        xPlayer.addWeapon('weapon_pistol', 50)
                    end
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn unrelated_job_getters_are_not_authorization() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('getter-with-arguments', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.getJob('police').name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('getter-method-call', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer:getJob().name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('getter-on-other-table', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local jobs = Jobs.Load()
                    if jobs.getJob().name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('getter-on-client-target', function(target)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local xTarget = ESX.GetPlayerFromId(target)
                    if xTarget.getJob().name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('getter-against-client-value', function(job)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.getJob().name ~= job then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
            "#,
        );
        assert_eq!(findings.len(), 5, "{findings:?}");
        assert!(findings.iter().all(|finding| {
            finding.message.contains("[missing-authorization]")
                || finding.message.contains("[guard-on-client-data]")
        }));
    }

    #[test]
    fn a_rewritten_player_object_invalidates_getter_authorization() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('forged-job-table', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.job = { name = 'police' }
                    if xPlayer.getJob().name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('forged-getter', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.getJob = function() return { name = 'police' } end
                    if xPlayer.getJob().name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('forged-group', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.group = 'admin'
                    if xPlayer.getGroup() ~= 'admin' then return end
                    DropPlayer(source, 'kicked')
                end)
            "#,
        );
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn esx_group_checks_are_verified_permissions() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('group-getter-kick', function(target)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.getGroup() ~= 'admin' then return end
                    DropPlayer(target, 'kicked')
                end)
                RegisterNetEvent('group-field-kick', function(target)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.group == 'admin' then
                        DropPlayer(target, 'kicked')
                    end
                end)
                RegisterNetEvent('group-admin-give', function(amount)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.getGroup() ~= 'admin' then return end
                    xPlayer.addMoney(amount)
                end)
            "#,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Low);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
        assert!(findings[0].message.contains("review manually"));
    }

    #[test]
    fn group_checks_on_other_players_or_values_authorize_nothing() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('group-of-target', function(target)
                    local xTarget = ESX.GetPlayerFromId(target)
                    if xTarget.getGroup() ~= 'admin' then return end
                    DropPlayer(target, 'kicked')
                end)
                RegisterNetEvent('group-unrelated', function(target)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if Settings.getGroup() ~= 'admin' then return end
                    DropPlayer(target, 'kicked')
                end)
                RegisterNetEvent('group-not-user', function(amount)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.getGroup() == 'user' then return end
                    xPlayer.addMoney(amount)
                end)
            "#,
        );
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.severity == Severity::Critical)
                .count(),
            1
        );
    }

    #[test]
    fn esx_balance_setters_are_money_sinks() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('set-cash', function(amount)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.setMoney(amount)
                end)
                RegisterNetEvent('set-bank', function(amount)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.setAccountMoney('bank', amount, 'reset')
                end)
                RegisterNetEvent('set-target', function(target)
                    local xTarget = ESX.GetPlayerFromId(target)
                    xTarget.setAccountMoney('bank', 0)
                end)
            "#,
        );
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].message.contains("[client-value-to-sink]"));
        assert_eq!(findings[1].severity, Severity::Critical);
        assert!(findings[1].message.contains("[client-value-to-sink]"));
        assert_eq!(findings[2].severity, Severity::High);
        assert!(findings[2].message.contains("[client-identity]"));
    }

    #[test]
    fn balance_setters_with_server_values_or_other_receivers_are_clean() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('reset-own-cash', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.setMoney(0)
                    xPlayer.setAccountMoney('bank', Config.StartingBank)
                end)
                RegisterNetEvent('unrelated-setter', function(amount)
                    local wallet = Wallets.Open(source)
                    wallet.setMoney(amount)
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn a_balance_setter_is_not_a_verified_payment() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('set-as-payment', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.setAccountMoney('money', 100) then
                        xPlayer.addWeapon('weapon_pistol', 1)
                    end
                end)
            "#,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("[missing-authorization]"));
    }

    #[test]
    fn locals_bound_to_player_job_or_group_parts_keep_authorization() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('local-job-getter', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.getJob()
                    if job.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('local-job-field', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.job
                    if job.name == 'police' then
                        xPlayer.addWeapon('weapon_pistol', 50)
                    end
                end)
                RegisterNetEvent('local-job-name', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local name = xPlayer.getJob().name
                    if name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('chained-locals', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.getJob()
                    local name = job.name
                    if name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('qbox-player-data', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    local data = player.PlayerData
                    if data.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('local-group', function(target)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local group = xPlayer.getGroup()
                    if group ~= 'admin' then return end
                    DropPlayer(target, 'kicked')
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn rewritten_or_unrelated_player_locals_are_not_authorization() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('write-through-local', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.getJob()
                    job.name = 'police'
                    if job.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('write-through-local-then-getter', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.getJob()
                    job.name = 'police'
                    if xPlayer.getJob().name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('write-through-local-then-field', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.getJob()
                    job.name = 'police'
                    if xPlayer.job.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('rebound-local', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.getJob()
                    job = { name = 'police' }
                    if job.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('one-branch-binding', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = { name = 'police' }
                    if GetGameTimer() > 0 then
                        job = xPlayer.getJob()
                    end
                    if job.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('out-of-scope', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    do
                        local job = xPlayer.getJob()
                    end
                    if job.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('unrelated-part', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local account = xPlayer.getAccount()
                    if account.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
                RegisterNetEvent('player-rebound', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local job = xPlayer.getJob()
                    xPlayer = Fake.Player()
                    if job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
            "#,
        );
        for finding in &findings {
            eprintln!(
                "XX {} {:?} {}",
                finding.location.line, finding.severity, finding.message
            );
        }
        assert_eq!(findings.len(), 8, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn a_local_job_of_a_client_selected_player_authorizes_nothing() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('target-local-job', function(target)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local xTarget = ESX.GetPlayerFromId(target)
                    local job = xTarget.getJob()
                    if job.name ~= 'police' then return end
                    xPlayer.addWeapon('weapon_pistol', 50)
                end)
            "#,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
    }

    fn handler_names(source: &str) -> Vec<String> {
        let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
        super::model::EventModel::from_resource(&resource)
            .handlers()
            .iter()
            .map(|handler| handler.event_name.clone())
            .collect()
    }

    #[test]
    fn core_objects_acquired_through_events_keep_callbacks_recognized() {
        assert_eq!(
            handler_names(
                r#"
                    ESX = nil
                    TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)
                    ESX.RegisterServerCallback('esx:global', function(source, cb, amount) end)
                "#
            ),
            ["esx:global"]
        );
        assert_eq!(
            handler_names(
                r#"
                    local ESX = nil
                    TriggerEvent('esx:getSharedObject', function(obj)
                        ESX = obj
                    end)
                    ESX.RegisterServerCallback('esx:local', function(source, cb, amount) end)
                "#
            ),
            ["esx:local"]
        );
        assert_eq!(
            handler_names(
                r#"
                    local Core = nil
                    TriggerEvent('QBCore:GetObject', function(obj) Core = obj end)
                    Core.Functions.CreateCallback('qb:renamed', function(source, cb, amount) end)
                "#
            ),
            ["qb:renamed"]
        );
    }

    #[test]
    fn unrelated_or_altered_event_acquisition_does_not_bind_the_root() {
        for source in [
            // An event that no policy declares.
            r#"
                ESX = nil
                TriggerEvent('my:getObject', function(obj) ESX = obj end)
                ESX.RegisterServerCallback('unknown:event', function(source, cb, amount) end)
            "#,
            // The callback stores another value.
            r#"
                ESX = nil
                TriggerEvent('esx:getSharedObject', function(obj) ESX = obj.Players end)
                ESX.RegisterServerCallback('other:value', function(source, cb, amount) end)
            "#,
            r#"
                ESX = nil
                TriggerEvent('esx:getSharedObject', function(obj, extra) ESX = extra end)
                ESX.RegisterServerCallback('other:parameter', function(source, cb, amount) end)
            "#,
            // A shadowed TriggerEvent is not the native.
            r#"
                local TriggerEvent = function() end
                ESX = nil
                TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)
                ESX.RegisterServerCallback('shadowed:trigger', function(source, cb, amount) end)
            "#,
            // A net event is not the framework's local handler.
            r#"
                ESX = nil
                TriggerServerEvent('esx:getSharedObject', function(obj) ESX = obj end)
                ESX.RegisterServerCallback('net:trigger', function(source, cb, amount) end)
            "#,
            // The root is replaced after the acquisition.
            r#"
                TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)
                ESX = {}
                ESX.RegisterServerCallback('replaced:root', function(source, cb, amount) end)
            "#,
        ] {
            assert!(handler_names(source).is_empty(), "{source}");
        }
    }

    #[test]
    fn handlers_registered_through_an_event_acquired_root_are_analyzed() {
        let findings = findings_for(
            r#"
                local ESX = nil
                TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)
                ESX.RegisterServerCallback('esx:pay', function(source, cb, amount)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.addMoney(amount)
                end)
            "#,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn renamed_core_objects_resolve_framework_contracts_inside_handlers() {
        let findings = findings_for(
            r#"
                local Core = exports['qb-core']:GetCoreObject()
                local Functions = QBCore.Functions
                Core.Functions.CreateCallback('alias:give', function(source, cb, amount)
                    local Player = Core.Functions.GetPlayer(source)
                    Player.Functions.AddMoney('cash', amount)
                end)
                RegisterNetEvent('alias:field', function(amount)
                    local Player = Functions.GetPlayer(source)
                    Player.Functions.AddMoney('cash', amount)
                end)
                RegisterNetEvent('alias:armory', function()
                    local Player = Core.Functions.GetPlayer(source)
                    if Player.PlayerData.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('alias:kick', function(target)
                    if not Core.Functions.HasPermission(source, 'admin') then return end
                    DropPlayer(target, 'kicked')
                end)
            "#,
        );
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|finding| {
            finding.severity == Severity::Critical
                && finding.message.contains("[client-value-to-sink]")
        }));
    }

    #[test]
    fn shadowed_or_replaced_core_aliases_are_not_framework_contracts() {
        let findings = findings_for(
            r#"
                local Core = exports['qb-core']:GetCoreObject()
                RegisterNetEvent('alias:shadowed', function(amount)
                    local Core = Fake.Load()
                    local Player = Core.Functions.GetPlayer(source)
                    Player.Functions.AddMoney('cash', amount)
                end)
                RegisterNetEvent('alias:reassigned', function(amount)
                    Core = Fake.Load()
                    local Player = Core.Functions.GetPlayer(source)
                    Player.Functions.AddMoney('cash', amount)
                end)
                RegisterNetEvent('alias:parameter', function(Core, amount)
                    local Player = Core.Functions.GetPlayer(source)
                    Player.Functions.AddMoney('cash', amount)
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");

        let findings = findings_for(
            r#"
                local Core = exports['qb-core']:GetCoreObject()
                Core = Fake.Load()
                RegisterNetEvent('alias:replaced-before-registration', function()
                    local Player = Core.Functions.GetPlayer(source)
                    if Player.PlayerData.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                local Other = {}
                RegisterNetEvent('alias:unrelated-table', function()
                    if not Other.Functions.HasPermission(source, 'admin') then return end
                    DropPlayer(source, 'kicked')
                end)
            "#,
        );
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| finding.message.contains("[missing-authorization]"))
        );
    }

    #[test]
    fn free_server_fixed_item_grants_are_unguarded_rewards() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('free:money-item', function()
                    exports.ox_inventory:AddItem(source, 'money', 500)
                end)
                RegisterNetEvent('free:esx', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    xPlayer.addInventoryItem('bread', 5)
                end)
                RegisterNetEvent('free:qb', function()
                    local Player = QBCore.Functions.GetPlayer(source)
                    Player.Functions.AddItem('lockpick', 1)
                end)
                RegisterNetEvent('free:config', function()
                    exports.ox_inventory:AddItem(source, Config.RewardItem, Config.RewardCount)
                end)
                RegisterNetEvent('free:distance-only', function()
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.ox_inventory:AddItem(source, 'apple', 1)
                end)
            "#,
        );
        assert_eq!(findings.len(), 5, "{findings:?}");
        assert!(findings.iter().all(|finding| {
            finding.severity == Severity::Medium && finding.message.contains("[unguarded-reward]")
        }));
    }

    #[test]
    fn entitled_or_client_selected_item_grants_are_not_unguarded_rewards() {
        let findings = findings_for(
            r#"
                local cooldowns = {}
                RegisterNetEvent('item:job', function()
                    local player = exports.qbx_core:GetPlayer(source)
                    if not player or player.PlayerData.job.name ~= 'police' then return end
                    exports.ox_inventory:AddItem(source, 'handcuffs', 1)
                end)
                RegisterNetEvent('item:ace', function()
                    if not IsPlayerAceAllowed(source, 'sast.items') then return end
                    exports.ox_inventory:AddItem(source, 'money', 500)
                end)
                RegisterNetEvent('item:distance-cooldown', function()
                    if (cooldowns[source] or 0) > GetGameTimer() then return end
                    cooldowns[source] = GetGameTimer() + 60000
                    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
                    exports.ox_inventory:AddItem(source, 'apple', 1)
                end)
                RegisterNetEvent('item:paid', function()
                    if exports.qbx_core:RemoveMoney(source, 'cash', 50, 'bakery') then
                        exports.ox_inventory:AddItem(source, 'bread', 5)
                    end
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");

        let findings = findings_for(
            r#"
                RegisterNetEvent('item:weapon', function()
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('item:client-count', function(count)
                    exports.ox_inventory:AddItem(source, 'bread', count)
                end)
            "#,
        );
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| !finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn checked_fixed_item_exchanges_pay_for_one_fixed_grant() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('craft:lockpick', function()
                    if not exports.ox_inventory:RemoveItem(source, 'iron', 2) then return end
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('craft:two-ingredients', function()
                    if not exports.ox_inventory:RemoveItem(source, 'iron', 2) then return end
                    if not exports.ox_inventory:RemoveItem(source, 'wood', 1) then return end
                    exports.ox_inventory:AddItem(source, 'toolbox', 1)
                end)
                RegisterNetEvent('craft:config', function()
                    if exports.ox_inventory:RemoveItem(source, Config.Recipe.input, Config.Recipe.count) then
                        exports.ox_inventory:AddItem(source, Config.Recipe.output, Config.Recipe.yield)
                    end
                end)
                RegisterNetEvent('craft:weapon', function()
                    if not exports.ox_inventory:RemoveItem(source, 'weapon_parts', 5) then return end
                    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
                end)
                RegisterNetEvent('sell:fish', function()
                    if exports.ox_inventory:RemoveItem(source, 'fish', 1) then
                        exports.qbx_core:AddMoney(source, 'cash', 50, 'fish-sale')
                    end
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn unverified_or_reused_exchanges_do_not_pay_for_grants() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('craft:unchecked', function()
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('craft:inverted', function()
                    if exports.ox_inventory:RemoveItem(source, 'iron', 2) then return end
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('craft:nothing-removed', function()
                    if not exports.ox_inventory:RemoveItem(source, 'iron', 0) then return end
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('craft:client-ingredient', function(item)
                    if not exports.ox_inventory:RemoveItem(source, item, 1) then return end
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('craft:other-player', function()
                    if not exports.ox_inventory:RemoveItem(1, 'iron', 2) then return end
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('craft:second-grant', function()
                    if not exports.ox_inventory:RemoveItem(source, 'iron', 2) then return end
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('sell:then-reward', function()
                    if not exports.ox_inventory:RemoveItem(source, 'fish', 1) then return end
                    exports.qbx_core:AddMoney(source, 'cash', 50)
                    exports.qbx_core:AddMoney(source, 'cash', 50)
                end)
            "#,
        );
        assert_eq!(findings.len(), 7, "{findings:?}");
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.message.contains("[unguarded-reward]"))
                .count(),
            6
        );
        // A client-chosen ingredient makes the guard itself client data.
        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::High && finding.message.contains("[guard-on-client-data]")
        }));
    }

    #[test]
    fn exchanges_require_a_removal_that_verifies_success() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"bag","sinks":[{"target":"Bag.Take","kind":"inventory_remove","arguments":{"recipient":1,"item":2,"amount":3}},{"target":"Bag.TakeChecked","kind":"inventory_remove","arguments":{"recipient":1,"item":2,"amount":3},"verifies_sale_removal":true}]}]}"#).unwrap();
        let findings_for = |source: &str| {
            ConfiguredNetworkEventRule(policy.clone()).analyze(&resource_with_source(
                "server/events.lua",
                source,
                ExecutionSide::Server,
            ))
        };
        let unverified = findings_for(
            "RegisterNetEvent('craft', function() if not Bag.Take(source, 'iron', 2) then return end exports.ox_inventory:AddItem(source, 'lockpick', 1) end)",
        );
        assert_eq!(unverified.len(), 1, "{unverified:?}");
        assert!(unverified[0].message.contains("[unguarded-reward]"));
        let verified = findings_for(
            "RegisterNetEvent('craft', function() if not Bag.TakeChecked(source, 'iron', 2) then return end exports.ox_inventory:AddItem(source, 'lockpick', 1) end)",
        );
        assert!(verified.is_empty(), "{verified:?}");
    }

    #[test]
    fn bundled_inventory_removals_pay_for_exchanges() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('craft:qb-inventory', function()
                    if not exports['qb-inventory']:RemoveItem(source, 'iron', 2, false, 'craft') then return end
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1, false, false, 'craft')
                end)
                RegisterNetEvent('craft:qb-player', function()
                    local Player = QBCore.Functions.GetPlayer(source)
                    if not Player.Functions.RemoveItem('iron', 2) then return end
                    Player.Functions.AddItem('lockpick', 1)
                end)
                RegisterNetEvent('craft:esx', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if not xPlayer.removeInventoryItem('iron', 2) then return end
                    xPlayer.addInventoryItem('lockpick', 1)
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn qb_inventory_exports_are_inventory_sinks() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('qb:give', function(item, amount)
                    exports['qb-inventory']:AddItem(source, item, amount)
                end)
                RegisterNetEvent('qb:free', function()
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('qb:other-resource', function(item, amount)
                    exports['qb-inventory-extra']:AddItem(source, item, amount)
                end)
            "#,
        );
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.message.contains("[client-value-to-sink]"))
                .count(),
            2
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }

    #[test]
    fn count_checks_make_unchecked_removals_pay_for_grants() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('count:ox-search', function()
                    if exports.ox_inventory:Search(source, 'count', 'iron') >= 2 then
                        exports.ox_inventory:RemoveItem(source, 'iron', 2)
                        exports.ox_inventory:AddItem(source, 'lockpick', 1)
                    end
                end)
                RegisterNetEvent('count:ox-local', function()
                    local count = exports.ox_inventory:GetItemCount(source, 'iron')
                    if count < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:reversed', function()
                    if 2 > exports.ox_inventory:GetItemCount(source, 'iron') then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:two-ingredients', function()
                    local iron = exports.ox_inventory:GetItemCount(source, 'iron')
                    local wood = exports.ox_inventory:GetItemCount(source, 'wood')
                    if iron < 2 or wood < 1 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:RemoveItem(source, 'wood', 1)
                    exports.ox_inventory:AddItem(source, 'toolbox', 1)
                end)
                RegisterNetEvent('count:esx', function()
                    local xPlayer = ESX.GetPlayerFromId(source)
                    if xPlayer.getInventoryItem('iron').count < 2 then return end
                    xPlayer.removeInventoryItem('iron', 2)
                    xPlayer.addInventoryItem('lockpick', 1)
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn count_checks_that_do_not_cover_the_removal_pay_for_nothing() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('count:other-item', function()
                    if exports.ox_inventory:GetItemCount(source, 'wood') < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:too-few', function()
                    if exports.ox_inventory:GetItemCount(source, 'iron') < 1 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:inverted', function()
                    if exports.ox_inventory:GetItemCount(source, 'iron') >= 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:other-player', function()
                    if exports.ox_inventory:GetItemCount(1, 'iron') < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:wrong-selector', function()
                    if exports.ox_inventory:Search(source, 'slots', 'iron') < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:no-removal', function()
                    if exports.ox_inventory:GetItemCount(source, 'iron') < 2 then return end
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:rebound-local', function()
                    local count = exports.ox_inventory:GetItemCount(source, 'iron')
                    count = 10
                    if count < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:after-wait', function()
                    local count = exports.ox_inventory:GetItemCount(source, 'iron')
                    Wait(1000)
                    if count < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:one-branch', function()
                    if GetGameTimer() > 0 then
                        if exports.ox_inventory:GetItemCount(source, 'iron') < 2 then return end
                    end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:esx-target', function(target)
                    local xPlayer = ESX.GetPlayerFromId(source)
                    local xTarget = ESX.GetPlayerFromId(target)
                    if xTarget.getInventoryItem('iron').count < 2 then return end
                    xPlayer.removeInventoryItem('iron', 2)
                    xPlayer.addInventoryItem('lockpick', 1)
                end)
            "#,
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.message.contains("[unguarded-reward]"))
                .count(),
            9,
            "{findings:?}"
        );
        // Counting a client-selected player's items makes the guard client data.
        assert_eq!(findings.len(), 10, "{findings:?}");
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[guard-on-client-data]"))
        );
    }

    #[test]
    fn item_checks_and_count_tables_make_unchecked_removals_pay_for_grants() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('check:qb-inventory', function()
                    if not exports['qb-inventory']:HasItem(source, 'iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:no-amount', function()
                    if exports['qb-inventory']:HasItem(source, 'iron') then
                        exports['qb-inventory']:RemoveItem(source, 'iron', 1)
                        exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                    end
                end)
                RegisterNetEvent('check:qbcore', function()
                    if not QBCore.Functions.HasItem(source, 'iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:qb-core-export', function()
                    if not exports['qb-core']:HasItem(source, 'iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:player', function()
                    local Player = QBCore.Functions.GetPlayer(source)
                    if not Player.Functions.HasItem('iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    Player.Functions.AddItem('lockpick', 1)
                end)
                RegisterNetEvent('check:local', function()
                    local hasIron = exports['qb-inventory']:HasItem(source, 'iron', 2)
                    if not hasIron then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:table-local', function()
                    local counts = exports.ox_inventory:Search(source, 'count', { 'iron', 'wood' })
                    if counts.iron < 2 or counts['wood'] < 1 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:RemoveItem(source, 'wood', 1)
                    exports.ox_inventory:AddItem(source, 'toolbox', 1)
                end)
                RegisterNetEvent('count:table-field', function()
                    if exports.ox_inventory:Search(source, 'count', { 'iron', 'wood' }).iron >= 2 then
                        exports.ox_inventory:RemoveItem(source, 'iron', 2)
                        exports.ox_inventory:AddItem(source, 'lockpick', 1)
                    end
                end)
            "#,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn item_checks_and_count_tables_that_do_not_cover_the_removal_pay_for_nothing() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('check:too-few', function()
                    if not exports['qb-inventory']:HasItem(source, 'iron', 1) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:item-table', function()
                    if not exports['qb-inventory']:HasItem(source, { 'iron', 'wood' }, 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:other-player', function()
                    if not exports['qb-inventory']:HasItem(1, 'iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:inverted', function()
                    if exports['qb-inventory']:HasItem(source, 'iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:zero-amount', function()
                    if not QBCore.Functions.HasItem(source, 'iron', 0) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 1)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('check:stale-local', function()
                    local hasIron = exports['qb-inventory']:HasItem(source, 'iron', 2)
                    if not hasIron then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                    if hasIron then
                        exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                        exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                    end
                end)
                RegisterNetEvent('count:table-unlisted', function()
                    local counts = exports.ox_inventory:Search(source, 'count', { 'iron', 'wood' })
                    if counts.stone < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'stone', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:table-written', function()
                    local counts = exports.ox_inventory:Search(source, 'count', { 'iron', 'wood' })
                    counts.iron = 10
                    if counts.iron < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:table-mixed-case', function()
                    local counts = exports.ox_inventory:Search(source, 'count', { 'Iron', 'wood' })
                    if counts.Iron < 2 then return end
                    exports.ox_inventory:RemoveItem(source, 'Iron', 2)
                    exports.ox_inventory:AddItem(source, 'lockpick', 1)
                end)
                RegisterNetEvent('count:unknown-removal', function(item)
                    if not exports['qb-inventory']:HasItem(source, 'iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                    if exports['qb-inventory']:HasItem(source, 'iron', 2) then
                        exports.ox_inventory:RemoveItem(source, Config.Items[1], 1)
                        exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                        exports['qb-inventory']:AddItem(source, 'lockpick', 1)
                    end
                end)
            "#,
        );
        let rewards: Vec<_> = findings
            .iter()
            .filter(|finding| finding.message.contains("[unguarded-reward]"))
            .collect();
        assert_eq!(rewards.len(), 10, "{findings:?}");
        assert_eq!(findings.len(), 10, "{findings:?}");
    }

    #[test]
    fn checks_on_another_players_items_pay_for_nothing() {
        let findings = findings_for(
            r#"
                RegisterNetEvent('check:target-player', function(target)
                    local Player = QBCore.Functions.GetPlayer(source)
                    local Target = QBCore.Functions.GetPlayer(target)
                    if not Target.Functions.HasItem('iron', 2) then return end
                    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
                    Player.Functions.AddItem('lockpick', 1)
                end)
            "#,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].message.contains("[unguarded-reward]"),
            "{findings:?}"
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
