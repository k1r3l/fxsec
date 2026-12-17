//! Framework idioms: ESX getters, groups and balance setters, player views, and
//! core objects.

use super::*;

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
        finding.severity == Severity::Critical && finding.message.contains("[client-value-to-sink]")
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
