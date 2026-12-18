//! Client data reaching sinks, and sink provenance when natives or framework
//! methods are shadowed or replaced.

use super::*;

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

fn client_sink_findings(findings: &[Finding]) -> Vec<(String, usize)> {
    findings
        .iter()
        .filter(|finding| finding.message.contains("Client-controlled value"))
        .map(|finding| {
            (
                finding.location.path.to_string_lossy().replace('\\', "/"),
                finding.location.line,
            )
        })
        .collect()
}

#[test]
fn follows_a_global_helper_declared_in_another_server_file() {
    let findings = findings_for_server_files(&[
        (
            "server/events.lua",
            "RegisterNetEvent('pay', function(amount)\n    GiveMoney(source, amount)\nend)",
        ),
        (
            "server/helpers.lua",
            "function GiveMoney(target, value)\n    exports.qbx_core:AddMoney(target, 'cash', value)\nend",
        ),
    ]);

    assert_eq!(
        client_sink_findings(&findings),
        [("fixture/server/helpers.lua".to_owned(), 2)]
    );
}

#[test]
fn a_global_helper_returns_client_data_across_files() {
    let findings = findings_for_server_files(&[
        (
            "server/helpers.lua",
            "function Clean(value)\n    return value\nend",
        ),
        (
            "server/events.lua",
            "RegisterNetEvent('pay', function(amount)\n    exports.qbx_core:AddMoney(source, 'cash', Clean(amount))\nend)",
        ),
    ]);

    assert_eq!(
        client_sink_findings(&findings),
        [("fixture/server/events.lua".to_owned(), 2)]
    );
}

#[test]
fn a_file_local_hides_a_global_helper_of_the_same_name() {
    // The handler calls its own file's local, which does not pay; the global
    // of the same name in the other file is never reached.
    let findings = findings_for_server_files(&[
        (
            "server/helpers.lua",
            "function GiveMoney(target, value)\n    exports.qbx_core:AddMoney(target, 'cash', value)\nend",
        ),
        (
            "server/events.lua",
            "local GiveMoney = print\nRegisterNetEvent('pay', function(amount)\n    GiveMoney(source, amount)\nend)",
        ),
    ]);

    assert!(client_sink_findings(&findings).is_empty(), "{findings:#?}");
}

#[test]
fn a_global_helper_reassigned_later_is_not_followed() {
    let findings = findings_for_server_files(&[
        (
            "server/helpers.lua",
            "function GiveMoney(target, value)\n    exports.qbx_core:AddMoney(target, 'cash', value)\nend",
        ),
        ("server/override.lua", "GiveMoney = print"),
        (
            "server/events.lua",
            "RegisterNetEvent('pay', function(amount)\n    GiveMoney(source, amount)\nend)",
        ),
    ]);

    assert!(client_sink_findings(&findings).is_empty(), "{findings:#?}");
}

#[test]
fn a_global_helper_declared_in_a_branch_is_followed_when_it_is_the_only_definition() {
    // If the branch did not run, `GiveMoney` is nil and the call fails, so
    // the branch's definition is the only one that can pay.
    let findings = findings_for_server_files(&[
        (
            "server/helpers.lua",
            "if Config.Pay then\n    function GiveMoney(target, value)\n        exports.qbx_core:AddMoney(target, 'cash', value)\n    end\nend",
        ),
        (
            "server/events.lua",
            "RegisterNetEvent('pay', function(amount)\n    GiveMoney(source, amount)\nend)",
        ),
    ]);

    assert_eq!(
        client_sink_findings(&findings),
        [("fixture/server/helpers.lua".to_owned(), 3)]
    );
}

#[test]
fn a_global_helper_defined_in_two_branches_follows_both_definitions() {
    let findings = findings_for_server_files(&[
        (
            "server/helpers.lua",
            "if Config.Pay then\n    function GiveMoney(target, value)\n        exports.qbx_core:AddMoney(target, 'cash', value)\n    end\nelse\n    function GiveMoney(target, value) end\nend",
        ),
        (
            "server/events.lua",
            "RegisterNetEvent('pay', function(amount)\n    GiveMoney(source, amount)\nend)",
        ),
    ]);

    // Either branch may have run, so the paying definition is followed.
    assert_eq!(
        client_sink_findings(&findings),
        [("fixture/server/helpers.lua".to_owned(), 3)]
    );
}

fn unmodeled_exports(source: &str) -> Vec<String> {
    findings_for(source)
        .into_iter()
        .filter(|finding| finding.message.contains("[unmodeled-export]"))
        .map(|finding| {
            assert_eq!(finding.severity, Severity::Info);
            finding.message
        })
        .collect()
}

#[test]
fn notes_client_data_reaching_an_export_no_policy_describes() {
    let notes = unmodeled_exports(
        "RegisterNetEvent('give', function(item) exports['my-inventory']:GiveItem(source, item) end)",
    );

    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("`exports.my-inventory:GiveItem`"));
}

#[test]
fn does_not_note_server_data_or_exports_of_described_resources() {
    assert!(
        unmodeled_exports(
            "RegisterNetEvent('give', function() exports['my-inventory']:GiveItem(source, 'bread') end)"
        )
        .is_empty()
    );
    // ox_inventory has contracts, so its other exports are not unknown.
    assert!(
        unmodeled_exports(
            "RegisterNetEvent('look', function(slot) exports.ox_inventory:GetSlot(source, slot) end)"
        )
        .is_empty()
    );
    // A local named exports is not FiveM's exports table.
    assert!(
        unmodeled_exports(
            "local exports = {}\nRegisterNetEvent('give', function(item) exports.inv:GiveItem(source, item) end)"
        )
        .is_empty()
    );
}

#[test]
fn follows_a_global_module_table_declared_in_another_server_file() {
    let findings = findings_for_server_files(&[
        (
            "server/events.lua",
            "RegisterNetEvent('pay', function(amount)\n    Bank:deposit(source, amount)\nend)",
        ),
        (
            "server/bank.lua",
            "Bank = {}\nfunction Bank:deposit(target, value)\n    exports.qbx_core:AddMoney(target, 'bank', value)\nend",
        ),
    ]);

    assert_eq!(
        client_sink_findings(&findings),
        [("fixture/server/bank.lua".to_owned(), 3)]
    );
}

#[test]
fn a_file_local_module_table_is_not_visible_in_another_file() {
    let findings = findings_for_server_files(&[
        (
            "server/bank.lua",
            "local Bank = {}\nfunction Bank.deposit(target, value)\n    exports.qbx_core:AddMoney(target, 'bank', value)\nend",
        ),
        (
            "server/events.lua",
            "RegisterNetEvent('pay', function(amount)\n    Bank.deposit(source, amount)\nend)",
        ),
    ]);

    assert!(client_sink_findings(&findings).is_empty(), "{findings:?}");
    assert!(
        findings
            .iter()
            .any(|finding| finding.message.contains("[unresolved-call]")),
        "{findings:?}"
    );
}

#[test]
fn a_method_is_followed_only_when_called_as_a_method() {
    let findings = findings_for_server_files(&[(
        "server/events.lua",
        "local Shop = {}\nfunction Shop:pay(target, value)\n    exports.qbx_core:AddMoney(target, 'cash', value)\nend\nRegisterNetEvent('pay', function(amount)\n    Shop.pay(source, amount)\nend)",
    )]);

    assert!(client_sink_findings(&findings).is_empty(), "{findings:?}");
}
