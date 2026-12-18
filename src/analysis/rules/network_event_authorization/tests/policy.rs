//! Contracts declared in custom policies: callbacks, core objects, sinks,
//! player methods, SQL queries and server configuration roots.

use super::*;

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
    // Without a contract the call is not a query API, but client data
    // reaching an undescribed resource's export is noted.
    let default = findings_with(Policy::default());
    assert_eq!(default.len(), 1, "{default:?}");
    assert_eq!(default[0].severity, Severity::Info);
    assert!(default[0].message.contains("[unmodeled-export]"));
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

    let other_resource =
        Policy::parse(r#"{"version":2,"server_config":[{"root":"Shared","resource":"other"}]}"#)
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
    // A table the policy describes is not an unresolved call.
    assert!(
        !findings
            .iter()
            .any(|finding| finding.message.contains("[unresolved-call]")),
        "{findings:?}"
    );
    // Without the contract nothing is a sink, but both calls are noted as
    // unresolved.
    let undescribed = InsecureNetworkEventRule.analyze(&grant);
    assert_eq!(undescribed.len(), 2, "{undescribed:?}");
    assert!(undescribed.iter().all(|finding| {
        finding.severity == Severity::Info && finding.message.contains("[unresolved-call]")
    }));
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
fn notes_sink_calls_that_do_not_reach_a_contract_argument() {
    // An off-by-one contract: GrantCash(target, account, amount) declared
    // with the amount as the fourth argument.
    let policy = |amount: usize| {
        Policy::parse(&format!(
            r#"{{"version":2,"frameworks":[{{"id":"mi_core","sinks":[{{"target":"MyCore.GrantCash","kind":"money_add","arguments":{{"recipient":1,"account":2,"amount":{amount}}}}}]}}]}}"#
        ))
        .unwrap()
    };
    let notes = |policy: Policy, call: &str| {
        ConfiguredNetworkEventRule(policy)
            .analyze(&resource_with_source(
                "server/events.lua",
                &format!("RegisterNetEvent('pay', function(amount) {call} end)"),
                ExecutionSide::Server,
            ))
            .into_iter()
            .filter(|finding| finding.message.contains("[contract-mismatch]"))
            .collect::<Vec<_>>()
    };

    let wrong = notes(policy(4), "MyCore.GrantCash(source, 'cash', amount)");
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert_eq!(wrong[0].severity, Severity::Info);
    assert!(
        wrong[0]
            .message
            .contains("reads the amount from argument 4")
    );

    assert!(notes(policy(3), "MyCore.GrantCash(source, 'cash', amount)").is_empty());
    // A last call or `...` argument may expand to the missing values.
    assert!(notes(policy(4), "MyCore.GrantCash(source, unpack(amount))").is_empty());
}

#[test]
fn custom_deferred_callbacks_and_yielding_calls_make_source_stale() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","deferred_callbacks":[{"target":"MyCore.Later","callback":2}],"yielding_calls":["MyCore.WaitReady"]}]}"#).unwrap();
    for body in [
        "MyCore.Later(1000, function() DropPlayer(source, 'bye') end)",
        "MyCore.WaitReady() DropPlayer(source, 'bye')",
    ] {
        let resource = resource_with_source(
            "server/events.lua",
            &format!("RegisterNetEvent('later', function() {body} end)"),
            ExecutionSide::Server,
        );
        let stale = |findings: Vec<Finding>| {
            findings
                .iter()
                .any(|finding| finding.message.contains("[stale-source]"))
        };
        assert!(
            stale(ConfiguredNetworkEventRule(policy.clone()).analyze(&resource)),
            "{body}"
        );
        assert!(
            !stale(InsecureNetworkEventRule.analyze(&resource)),
            "{body}"
        );
    }
}

#[test]
fn custom_sensitive_state_keys_raise_the_severity_of_client_writes() {
    let policy = Policy::parse(
        r#"{"version":2,"frameworks":[{"id":"mi_core","sensitive_state_keys":["isAdmin"]}]}"#,
    )
    .unwrap();
    let resource = resource_with_source(
        "server/events.lua",
        "RegisterNetEvent('state', function(value) Player(source).state.isAdmin = value end)",
        ExecutionSide::Server,
    );
    let severity = |findings: Vec<Finding>| {
        findings
            .iter()
            .find(|finding| finding.message.contains("[client-value-to-sink]"))
            .map(|finding| finding.severity)
    };
    assert_eq!(
        severity(ConfiguredNetworkEventRule(policy).analyze(&resource)),
        Some(Severity::High)
    );
    assert_eq!(
        severity(InsecureNetworkEventRule.analyze(&resource)),
        Some(Severity::Medium)
    );
}
