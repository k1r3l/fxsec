//! Authorization, ACE privilege and distance guards, and how branches and
//! conditions prove or fail to prove them.

use super::*;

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

#[test]
fn an_ace_guard_in_a_global_helper_of_another_file_is_a_privilege_check() {
    let guarded = findings_for_server_files(&[
        (
            "server/permissions.lua",
            "function IsAdmin(src)\n    return IsPlayerAceAllowed(src, 'command')\nend",
        ),
        (
            "server/events.lua",
            "RegisterNetEvent('admin:pay', function(target, amount)\n    if not IsAdmin(source) then return end\n    exports.qbx_core:AddMoney(target, 'cash', amount)\nend)",
        ),
    ]);
    let unguarded = findings_for_server_files(&[
        (
            "server/permissions.lua",
            "function IsAdmin(src)\n    return true\nend",
        ),
        (
            "server/events.lua",
            "RegisterNetEvent('admin:pay', function(target, amount)\n    if not IsAdmin(source) then return end\n    exports.qbx_core:AddMoney(target, 'cash', amount)\nend)",
        ),
    ]);

    assert!(!guarded.is_empty());
    assert!(
        guarded
            .iter()
            .all(|finding| finding.severity == Severity::Low),
        "{guarded:#?}"
    );
    assert!(
        unguarded
            .iter()
            .any(|finding| finding.severity == Severity::Critical),
        "{unguarded:#?}"
    );
}

#[test]
fn an_entity_type_or_model_check_keeps_the_finding_at_low_severity() {
    for check in [
        "if GetEntityType(entity) ~= 2 then return end",
        "if not Config.models[GetEntityModel(entity)] then return end",
        "if GetEntityModel(entity) ~= `adder` then return end",
    ] {
        let findings = findings_for(&format!(
            "RegisterNetEvent('lock', function(netId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    {check}
    SetVehicleDoorsLocked(entity, 2)
end)"
        ));
        let entity = findings
            .iter()
            .filter(|finding| finding.message.contains("[client-entity]"))
            .collect::<Vec<_>>();
        assert_eq!(entity.len(), 1, "{check}: {findings:#?}");
        assert_eq!(entity[0].severity, Severity::Low, "{check}");
    }
}

#[test]
fn an_entity_kind_compared_with_client_data_proves_nothing() {
    let findings = findings_for(
        "RegisterNetEvent('lock', function(netId, model)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if GetEntityModel(entity) ~= model then return end
    SetVehicleDoorsLocked(entity, 2)
end)",
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.severity == Severity::Medium
                && finding.message.contains("[client-entity]")),
        "{findings:#?}"
    );
}

#[test]
fn a_distance_check_on_a_replaced_entity_proves_nothing_about_the_new_one() {
    let findings = findings_for(
        "RegisterNetEvent('delete', function(netId, otherId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    local distance = #(GetEntityCoords(entity) - GetEntityCoords(GetPlayerPed(source)))
    entity = NetworkGetEntityFromNetworkId(otherId)
    if distance > 5.0 then return end
    DeleteEntity(entity)
end)",
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.message.contains("[client-entity]")),
        "{findings:#?}"
    );
}
