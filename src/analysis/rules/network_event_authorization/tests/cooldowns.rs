//! Cooldowns: configured check and arm calls, and cooldown tables indexed by
//! the triggering client.

use super::*;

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
        let resource = resource_with_source("server/events.lua", &variant, ExecutionSide::Server);
        let findings = InsecureNetworkEventRule.analyze(&resource);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[unguarded-reward]"))
        );
    }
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

const PAID_JOB: &str = "RegisterNetEvent('job:pay', function()
    local src = source
    if onCooldown(src) then return end
    Cooldowns[src] = os.time() + 600
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
end)";

#[test]
fn a_cooldown_helper_of_another_file_guards_a_global_table() {
    let findings = super::findings_for_server_files(&[
        (
            "server/utils.lua",
            "Cooldowns = {}\nfunction onCooldown(src)\n    return Cooldowns[src] and Cooldowns[src] > os.time()\nend",
        ),
        ("server/events.lua", PAID_JOB),
    ]);

    assert!(
        !findings
            .iter()
            .any(|finding| finding.message.contains("[unguarded-reward]")),
        "{findings:#?}"
    );
}

#[test]
fn a_cooldown_helper_of_another_file_does_not_guard_its_private_table() {
    // `Cooldowns` in utils.lua is that file's local; the handler writes a
    // global of the same name, which the helper never reads.
    let findings = super::findings_for_server_files(&[
        (
            "server/utils.lua",
            "local Cooldowns = {}\nfunction onCooldown(src)\n    return Cooldowns[src] and Cooldowns[src] > os.time()\nend",
        ),
        ("server/events.lua", PAID_JOB),
    ]);

    assert!(
        findings
            .iter()
            .any(|finding| finding.message.contains("[unguarded-reward]")),
        "{findings:#?}"
    );
}

const ARMED_JOB: &str = "RegisterNetEvent('job:armed', function()
    local src = source
    if isOnCooldown(src) then return end
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
end)";

#[test]
fn a_helper_of_another_file_that_checks_and_arms_its_private_table_guards_a_reward() {
    let findings = super::findings_for_server_files(&[
        (
            "server/utils.lua",
            "local Cooldowns = {}
function isOnCooldown(src)
    if Cooldowns[src] and Cooldowns[src] > os.time() then return true end
    Cooldowns[src] = os.time() + 600
    return false
end",
        ),
        ("server/events.lua", ARMED_JOB),
    ]);

    assert!(
        !findings
            .iter()
            .any(|finding| finding.message.contains("[unguarded-reward]")),
        "{findings:#?}"
    );
}

#[test]
fn a_helper_that_arms_its_private_table_only_when_refusing_does_not_guard_a_reward() {
    let findings = super::findings_for_server_files(&[
        (
            "server/utils.lua",
            "local Cooldowns = {}
function isOnCooldown(src)
    if Cooldowns[src] and Cooldowns[src] > os.time() then
        Cooldowns[src] = os.time() + 600
        return true
    end
    return false
end",
        ),
        ("server/events.lua", ARMED_JOB),
    ]);

    assert!(
        findings
            .iter()
            .any(|finding| finding.message.contains("[unguarded-reward]")),
        "{findings:#?}"
    );
}

#[test]
fn a_private_cooldown_of_another_file_is_not_the_callers_table_of_the_same_name() {
    // The caller clears its own `Cooldowns`, a global the helper never
    // reads; the helper's private table stays armed.
    let findings = super::findings_for_server_files(&[
        (
            "server/utils.lua",
            "local Cooldowns = {}
function isOnCooldown(src)
    if Cooldowns[src] and Cooldowns[src] > os.time() then return true end
    Cooldowns[src] = os.time() + 600
    return false
end",
        ),
        (
            "server/events.lua",
            "RegisterNetEvent('job:armed', function()
    local src = source
    if isOnCooldown(src) then return end
    Cooldowns[src] = nil
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
end)",
        ),
    ]);

    assert!(
        !findings
            .iter()
            .any(|finding| finding.message.contains("[unguarded-reward]")),
        "{findings:#?}"
    );
}
