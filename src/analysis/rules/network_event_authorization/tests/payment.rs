//! Payments that entitle a grant: shop purchases, sales, fixed rewards, item
//! exchanges, count checks and item checks.

use super::*;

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
    // The other resource's AddItem is not a sink; it is only noted as an
    // export no policy describes.
    assert_eq!(findings.len(), 4, "{findings:?}");
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.message.contains("[client-value-to-sink]"))
            .count(),
        2
    );
    assert!(findings.iter().any(|finding| {
        finding.severity == Severity::Info
            && finding.message.contains("[unmodeled-export]")
            && finding.message.contains("qb-inventory-extra")
    }));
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
    // `count:after-wait` reads `source` after `Wait(1000)`, when it may
    // name another player.
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.message.contains("[stale-source]"))
            .count(),
        2,
        "{findings:?}"
    );
    // Counting a client-selected player's items makes the guard client data.
    assert_eq!(findings.len(), 12, "{findings:?}");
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
