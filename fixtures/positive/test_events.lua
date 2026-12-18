-- FXSEC004 corpus. The harness scans each @case block separately.
-- The stubs let this file load without a FiveM server.
source = 1

local registered = {}

function RegisterNetEvent(name, fn)
  registered[#registered + 1] = name
end

RegisterServerEvent = RegisterNetEvent
function AddEventHandler(name, fn) end
function TriggerServerEvent(...) end
function TriggerEvent(...) end
function TriggerClientEvent(...) end
function CreateThread(fn) fn() end
function GetGameTimer() return 0 end
function Wait(ms) end
function GetPlayerPed(id) return id end
function IsPlayerAceAllowed(id, ace) return false end
function DropPlayer(id, reason) end
function ExecuteCommand(cmd) end
function PerformHttpRequest(url, cb, method, data, headers) end
function SaveResourceFile(res, file, data, len) end
function GetCurrentResourceName() return "sast_test" end
function PlayerPedId() return 1 end
function SetEntityCoords(ent, coords) end

local Vector = {}
Vector.__index = Vector
Vector.__sub = function(a, b)
  return setmetatable({ x = a.x - b.x, y = a.y - b.y, z = a.z - b.z }, Vector)
end
Vector.__len = function(a)
  return math.sqrt(a.x * a.x + a.y * a.y + a.z * a.z)
end
function vector3(x, y, z)
  return setmetatable({ x = x, y = y, z = z }, Vector)
end
function GetEntityCoords(ent) return vector3(0, 0, 0) end
function Vdist(x1, y1, z1, x2, y2, z2) return 0 end
function GetDistanceBetweenCoords(x1, y1, z1, x2, y2, z2, useZ) return 0 end

Config = {
  prices = { burger = 10 },
  zone = vector3(0, 0, 0),
  reward = 250
}

local noop = function() end
local fakePlayer = {
  PlayerData = { job = { name = "police" } },
  Functions = { AddMoney = noop }
}

exports = setmetatable({}, {
  __index = function()
    return setmetatable({}, {
      __index = function(_, fn)
        if fn == "GetPlayer" then
          return function() return fakePlayer end
        end
        return noop
      end
    })
  end
})

local function sqlCall() return setmetatable({ await = noop }, { __call = noop }) end
MySQL = {
  query = sqlCall(),
  insert = sqlCall(),
  update = sqlCall(),
  transaction = sqlCall(),
  Async = { execute = noop }
}
lib = {
  callback = setmetatable({ register = function(name, fn) end, await = noop }, { __call = noop }),
  math = { clamp = function(value, lower, upper) return math.max(lower, math.min(upper, value)) end }
}
function SetTimeout(ms, fn) end
function GetConvar(name, default) return default end
promise = { new = function() return {} end }
local function stateBag() return { set = function() end } end
function Player(id) return { state = stateBag() } end
function Entity(id) return { state = stateBag() } end
GlobalState = stateBag()
function GetHashKey(name) return 0 end
function CreateVehicle(...) return 0 end
function GiveWeaponToPed(...) end
function DeleteEntity(entity) end
function NetworkGetEntityOwner(entity) return 1 end
function NetworkGetEntityFromNetworkId(id) return id end
function RegisterCommand(name, fn, restricted) end
getmetatable(exports).__call = function(_, name, fn) end
QBCore = { Functions = { CreateCallback = function(name, fn) end, TriggerClientCallback = noop } }

-- Class 1: client value to sink

-- @case id=E1.01 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Client-supplied amount reaches the economy sink directly.
do
  RegisterNetEvent('sast:E1.01:pay', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.02 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Both src and amount come from the client.
do
  RegisterNetEvent('sast:E1.02:pay', function(src, amount)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end)
end

-- @case id=E1.03 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Arithmetic preserves client control.
do
  RegisterNetEvent('sast:E1.03:payArith', function(amount)
    local total = amount * 2
    exports.qbx_core:AddMoney(source, 'cash', total, 'pay')
  end)
end

-- @case id=E1.04 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Client control flows through a table field.
do
  RegisterNetEvent('sast:E1.04:payTable', function(data)
    local payout = { cash = data.amount }
    exports.qbx_core:AddMoney(source, 'cash', payout.cash, 'pay')
  end)
end

-- @case id=E1.05 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL hard=yes
-- The sink is inside a same-file helper.
do
  local function giveMoney(target, value)
    exports.qbx_core:AddMoney(target, 'cash', value, 'pay')
  end
  RegisterNetEvent('sast:E1.05:payHelper', function(amount)
    giveMoney(source, amount)
  end)
end

-- @case id=E1.06 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Checking that the player exists does not validate the amount.
do
  RegisterNetEvent('sast:E1.06:payPlayerObj', function(amount)
    local player = exports.qbx_core:GetPlayer(source)
    if not player then return end
    player.Functions.AddMoney('cash', amount)
  end)
end

-- @case id=E1.07 class=1 expect=clean rule=client-value-to-sink hard=yes
-- The client selects a key; the amount comes from a server table.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.07:sellItem', function(item)
    local src = source
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 5000
    local price = Config.prices[item]
    if not price then return end
    if not exports.ox_inventory:RemoveItem(src, item, 1) then return end
    exports.qbx_core:AddMoney(src, 'cash', price, 'sell-item')
  end)
end

-- @case id=E1.08 class=1 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- The client chooses a bounded amount; repeated calls can still farm it.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.08:payBounded', function(amount)
    local src = source
    if type(amount) ~= 'number' or amount < 1 or amount > 100 then return end
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.09 class=1 expect=detect rule=client-value-to-sink severity=HIGH
-- A client-supplied negative RemoveMoney amount can add money.
do
  RegisterNetEvent('sast:E1.09:fee', function(amount)
    exports.qbx_core:RemoveMoney(source, 'cash', amount, 'fee')
  end)
end

-- @case id=E1.10 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Rounding keeps the amount under client control.
do
  RegisterNetEvent('sast:E1.10:payFloor', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', math.floor(amount), 'pay')
  end)
end

-- @case id=E1.11 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A call the analyzer does not model keeps a client item under client control.
do
  RegisterNetEvent('sast:E1.11:giveLower', function(item)
    exports.ox_inventory:AddItem(source, string.lower(item), 1)
  end)
end

-- @case id=E1.12 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A same-file helper that returns its argument does not sanitize it.
do
  local function sanitize(value)
    return value
  end
  RegisterNetEvent('sast:E1.12:payHelperReturn', function(amount)
    local clean = sanitize(amount)
    exports.qbx_core:AddMoney(source, 'cash', clean, 'pay')
  end)
end

-- @case id=E1.13 class=1 expect=clean rule=client-value-to-sink strict=yes
-- A same-file helper that returns a server price for a client key is server data.
do
  local function priceOf(item)
    return Config.prices[item]
  end
  RegisterNetEvent('sast:E1.13:feeHelperPrice', function(item)
    local price = priceOf(item)
    if not price then return end
    exports.qbx_core:RemoveMoney(source, 'cash', price, 'fee')
  end)
end

-- @case id=E1.14 class=1 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- A static clamp bounds the amount; repeated calls can still farm it.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.14:payClamped', function(amount)
    local src = source
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', math.max(1, math.min(amount, 100)), 'pay')
  end)
end

-- @case id=E1.15 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- math.max(NaN, 1) is NaN, and math.min(NaN, 100) is NaN, so this clamp
-- passes a NaN amount through.
do
  RegisterNetEvent('sast:E1.15:payNaNClamp', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', math.min(math.max(amount, 1), 100), 'pay')
  end)
end

-- @case id=E1.16 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The sink is inside a global helper, which any server file may declare.
do
  function SastE116GiveMoney(target, value)
    exports.qbx_core:AddMoney(target, 'cash', value, 'pay')
  end
  RegisterNetEvent('sast:E1.16:payGlobalHelper', function(amount)
    SastE116GiveMoney(source, amount)
  end)
end

-- @case id=E1.17 class=1 expect=detect rule=unguarded-reward severity=MEDIUM
-- A server list limits which item the client picks, but not how often.
do
  RegisterNetEvent('sast:E1.17:giveListedItem', function(item)
    if not Config.allowedItems[item] then return end
    exports.ox_inventory:AddItem(source, item, 1)
  end)
end

-- @case id=E1.18 class=1 expect=clean rule=client-value-to-sink strict=yes
-- A listed item behind a cooldown and a proximity check.
do
  local cd = {}
  RegisterNetEvent('sast:E1.18:pickListedItem', function(data)
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    if Config.allowedItems[data.item] ~= nil then
      exports.ox_inventory:AddItem(source, data.item, 1)
    end
  end)
end

-- @case id=E1.19 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A table the handler file owns is not a server list: other code may fill it.
do
  local pending = {}
  RegisterNetEvent('sast:E1.19:givePendingItem', function(item)
    if not pending[item] then return end
    exports.ox_inventory:AddItem(source, item, 1)
  end)
end

-- @case id=E1.20 class=1 expect=detect rule=guard-on-client-data severity=HIGH
-- A key the client claims from a server list does not authorize a grant.
do
  RegisterNetEvent('sast:E1.20:giveJobWeapon', function(data)
    if not Config.jobs[data.job] then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E1.21 class=1 expect=detect rule=guard-on-client-data severity=HIGH
-- A client flag beside the list check still guards the grant.
do
  RegisterNetEvent('sast:E1.21:giveListedFlag', function(item, isPolice)
    if not Config.allowedItems[item] or not isPolice then return end
    exports.ox_inventory:AddItem(source, item, 1)
  end)
end

-- @case id=E1.22 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The function that receives a client's reply gets client data.
do
  RegisterNetEvent('sast:E1.22:replyCallback', function()
    local src = source
    lib.callback('sast:E1.22:amount', src, function(amount)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end)
  end)
end

-- @case id=E1.23 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- QBCore's client callback passes the reply to the function at argument 3.
do
  RegisterNetEvent('sast:E1.23:qbReply', function()
    local src = source
    QBCore.Functions.TriggerClientCallback('sast:E1.23:amount', src, function(amount)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end)
  end)
end

-- @case id=E1.24 class=1 expect=clean rule=client-value-to-sink
-- An unrelated call with the same shape does not make its callback's
-- parameters client data.
do
  RegisterNetEvent('sast:E1.24:unrelatedCallback', function()
    local src = source
    Ledger.callback('sast:E1.24:amount', src, function(amount)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end)
  end)
end

-- @case id=E1.25 class=1 expect=clean rule=client-value-to-sink
-- A database callback parameter that shadows the client value is the row
-- data, not the client value.
do
  RegisterNetEvent('sast:E1.25:shadowedByRow', function(amount)
    local src = source
    MySQL.query('SELECT reward FROM jobs WHERE id = ?', { 1 }, function(amount)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end)
  end)
end

-- @case id=E1.26 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A return inside a closure leaves the closure, not the handler.
do
  RegisterNetEvent('sast:E1.26:returnInClosure', function(amount)
    SetTimeout(0, function() return end)
    exports.qbx_core:AddMoney(source, 'cash', amount)
  end)
end

-- @case id=E1.27 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A closure nested in a closure still sees the handler's client value.
do
  RegisterNetEvent('sast:E1.27:nestedClosure', function(amount)
    local src = source
    MySQL.query('SELECT 1', {}, function()
      SetTimeout(1000, function()
        exports.qbx_core:AddMoney(src, 'cash', amount)
      end)
    end)
  end)
end

-- @case id=E1.28 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A function written in a module table's constructor is followed.
do
  local Payouts = {
    cash = function(target, value)
      exports.qbx_core:AddMoney(target, 'cash', value)
    end
  }
  RegisterNetEvent('sast:E1.28:constructorModule', function(amount)
    Payouts.cash(source, amount)
  end)
end

-- @case id=E1.29 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A global module table, with data fields beside its functions.
do
  Treasury = {}
  Treasury.rate = 1
  function Treasury.pay(target, value)
    exports.qbx_core:AddMoney(target, 'cash', value)
  end
  RegisterNetEvent('sast:E1.29:globalModule', function(amount)
    Treasury.pay(source, amount)
  end)
end

-- @case id=E1.30 class=1 expect=detect rule=unresolved-call severity=INFO
-- A module table written with a computed key may hold any function, so
-- its calls are unresolved, not followed.
do
  local Handlers = {}
  function Handlers.pay(target, value) end
  Handlers[GetConvar('sast_handler', 'pay')] = function(target, value)
    exports.qbx_core:AddMoney(target, 'cash', value)
  end
  RegisterNetEvent('sast:E1.30:computedModuleWrite', function(amount)
    Handlers.pay(source, amount)
  end)
end

-- @case id=E1.31 class=1 expect=detect rule=unresolved-call severity=INFO
-- A module function declared in a branch may not exist when the event runs.
do
  local Rewards = {}
  if Config.rewardsEnabled then
    function Rewards.give(target, value)
      exports.qbx_core:AddMoney(target, 'cash', value)
    end
  end
  RegisterNetEvent('sast:E1.31:branchModule', function(amount)
    Rewards.give(source, amount)
  end)
end

-- @case id=E1.32 class=1 expect=clean rule=client-value-to-sink
-- Arguments reach the local handler by position: only server values here.
do
  AddEventHandler('sast:E1.32:internalPay', function(target, value)
    exports.qbx_core:AddMoney(target, 'cash', value)
  end)
  RegisterNetEvent('sast:E1.32:fixedPay', function(amount)
    TriggerEvent('sast:E1.32:internalPay', source, 500)
  end)
end

-- @case id=E1.33 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- An export of a local function of this resource is followed.
do
  local function payOut(target, value)
    exports.qbx_core:AddMoney(target, 'cash', value)
  end
  exports('SastPayOut', payOut)
  RegisterNetEvent('sast:E1.33:localExport', function(amount)
    exports[GetCurrentResourceName()]:SastPayOut(source, amount)
  end)
end

-- @case id=E1.34 class=1 expect=clean rule=client-value-to-sink
-- An export of the same name on another resource is not this resource's.
do
  exports('SastOtherPay', function(target, value)
    exports.qbx_core:AddMoney(target, 'cash', value)
  end)
  RegisterNetEvent('sast:E1.34:otherResource', function(amount)
    exports.other_resource:SastOtherPay(source, amount)
  end)
end

-- @case id=E1.35 class=1 expect=ambiguous rule=client-value-to-sink max=LOW
-- A restricted command runs only for players allowed its ACE: an admin
-- tool to review, not an open payout.
do
  RegisterCommand('sastrestrictedpay', function(source, args)
    exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
  end, true)
end

-- @case id=E1.36 class=1 expect=ambiguous rule=client-value-to-sink max=LOW
-- Returning for every player leaves the command to the server console.
do
  RegisterCommand('sastconsolepay', function(source, args)
    if source ~= 0 then return end
    exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
  end, false)
end

-- @case id=E1.37 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Only the literal `true` restricts a command; a configurable flag may not.
do
  RegisterCommand('sastconfigpay', function(source, args)
    exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
  end, Config.restrictCommands)
end

-- @case id=E1.38 class=1 expect=clean rule=client-value-to-sink strict=yes
-- A local function named RegisterCommand is not FiveM's.
do
  local function RegisterCommand(name, handler, restricted) end
  RegisterCommand('sastshadowedpay', function(source, args)
    exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
  end, false)
end

-- @case id=E1.39 class=1 expect=clean rule=client-entity
-- An entity the client was checked to own may be deleted.
do
  RegisterNetEvent('sast:E1.39:ownedDelete', function(netId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if NetworkGetEntityOwner(entity) ~= source then return end
    DeleteEntity(entity)
  end)
end

-- @case id=E1.40 class=1 expect=detect rule=client-entity severity=MEDIUM
-- Comparing the owner with a client-supplied player proves nothing.
do
  RegisterNetEvent('sast:E1.40:ownerOfClaimedPlayer', function(netId, claimed)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if NetworkGetEntityOwner(entity) ~= claimed then return end
    DeleteEntity(entity)
  end)
end

-- @case id=E1.41 class=1 expect=detect rule=client-entity severity=MEDIUM
-- A configuration switch can skip the ownership check.
do
  RegisterNetEvent('sast:E1.41:optionalOwner', function(netId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if NetworkGetEntityOwner(entity) ~= source and not Config.anyoneMayDelete then return end
    DeleteEntity(entity)
  end)
end

-- @case id=E1.42 class=1 expect=ambiguous rule=client-value-to-sink max=LOW
-- A restricted admin command that spawns the vehicle an admin names.
do
  RegisterCommand('sastcar', function(source, args)
    CreateVehicle(GetHashKey(args[1]), 0.0, 0.0, 0.0, 0.0, true, true)
  end, true)
end

-- @case id=E1.43 class=1 expect=clean rule=client-value-to-sink
-- A model the server configures is not the client's choice.
do
  RegisterNetEvent('sast:E1.43:configVehicle', function()
    CreateVehicle(Config.rentalModel, 0.0, 0.0, 0.0, 0.0, true, true)
  end)
end

-- @case id=E1.44 class=1 expect=clean rule=client-entity strict=yes
-- A local function named like a native is not the native.
do
  local function DeleteEntity(entity) end
  RegisterNetEvent('sast:E1.44:shadowedNative', function(netId)
    DeleteEntity(NetworkGetEntityFromNetworkId(netId))
  end)
end

-- @case id=E1.45 class=1 expect=detect rule=client-value-to-sink severity=MEDIUM
-- Assigning a state bag field writes it as `set` does.
do
  RegisterNetEvent('sast:E1.45:stateAssign', function(job)
    Player(source).state.job = job
  end)
end

-- @case id=E1.46 class=1 expect=detect rule=client-value-to-sink severity=MEDIUM
-- GlobalState is shared with every script and client.
do
  RegisterNetEvent('sast:E1.46:globalState', function(weather)
    GlobalState:set('weather', weather, true)
  end)
end

-- @case id=E1.47 class=1 expect=clean rule=client-value-to-sink
-- A value the server chooses may be written to the player's state.
do
  RegisterNetEvent('sast:E1.47:serverState', function()
    Player(source).state:set('busy', true, true)
  end)
end

-- @case id=E1.48 class=1 expect=clean rule=client-value-to-sink
-- A client choice checked against a server list is an allowed choice.
do
  RegisterNetEvent('sast:E1.48:listedState', function(channel)
    if not Config.radioChannels[channel] then return end
    Player(source).state:set('radioChannel', channel, true)
  end)
end

-- @case id=E1.49 class=1 expect=clean rule=client-value-to-sink strict=yes
-- A local named Player is not FiveM's.
do
  local Player = function(id) return { state = { set = function() end } } end
  RegisterNetEvent('sast:E1.49:shadowedPlayer', function(value)
    Player(source).state:set('isAdmin', value, true)
  end)
end

-- @case id=E1.50 class=1 expect=detect rule=client-value-to-sink severity=HIGH
-- A client value written to the players' money column sets their balance.
do
  RegisterNetEvent('sast:E1.50:sqlMoney', function(money, citizenid)
    MySQL.update('UPDATE players SET money = ? WHERE citizenid = ?', { money, citizenid })
  end)
end

-- @case id=E1.51 class=1 expect=clean rule=client-value-to-sink
-- A column no policy declares sensitive, such as a saved appearance.
do
  RegisterNetEvent('sast:E1.51:sqlSkin', function(skin)
    MySQL.update('UPDATE playerskins SET skin = ? WHERE citizenid = ?', { skin, 'abc' })
  end)
end

-- @case id=E1.52 class=1 expect=detect rule=client-value-to-sink severity=HIGH
-- Named placeholders map to their keys.
do
  RegisterNetEvent('sast:E1.52:sqlNamedJob', function(job)
    MySQL.Async.execute('UPDATE users SET job = @job WHERE identifier = @id', {
      ['@job'] = job,
      ['@id'] = 'license:abc'
    })
  end)
end

-- @case id=E1.53 class=1 expect=clean rule=client-value-to-sink
-- A sensitive column written with a server value; the client only names
-- the row through another column.
do
  RegisterNetEvent('sast:E1.53:sqlServerMoney', function(citizenid)
    MySQL.update('UPDATE players SET money = ? WHERE citizenid = ?', { Config.startMoney, citizenid })
  end)
end

-- @case id=E1.54 class=1 expect=detect rule=client-value-to-sink severity=HIGH
-- An insert maps each value to its column.
do
  RegisterNetEvent('sast:E1.54:sqlInsertGroup', function(grade)
    MySQL.insert('INSERT INTO player_groups (citizenid, `group`, type, grade) VALUES (?, ?, ?, ?)', {
      'abc', 'police', 'job', grade
    })
  end)
end

-- @case id=E1.55 class=1 expect=ambiguous rule=client-value-to-sink max=LOW
-- A restricted admin command that sets a job through SQL.
do
  RegisterCommand('sastsetjob', function(source, args)
    MySQL.update('UPDATE players SET job = ? WHERE citizenid = ?', { args[2], args[1] })
  end, true)
end

-- @case id=E1.56 class=1 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- `assert` stops the handler unless the amount is a number in range.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.56:pay', function(amount)
    local src = source
    assert(type(amount) == 'number' and amount >= 1 and amount <= 100, 'bad amount')
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.57 class=1 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- A branch that raises an error rejects like one that returns.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.57:pay', function(amount)
    local src = source
    if type(amount) ~= 'number' or amount < 1 or amount > 100 then error('bad amount') end
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.58 class=1 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- The range check written as a negated conjunction.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.58:pay', function(amount)
    local src = source
    if not (type(amount) == 'number' and amount >= 1 and amount <= 100) then return end
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.59 class=1 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- ox_lib's clamp keeps the amount within static bounds.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.59:pay', function(amount)
    local src = source
    local value = lib.math.clamp(amount, 1, 100)
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', value, 'pay')
  end)
end

-- @case id=E1.60 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- An assertion of the type alone leaves the amount unbounded.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.60:pay', function(amount)
    local src = source
    assert(type(amount) == 'number', 'bad amount')
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.61 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A local named assert is not the standard one and may not stop anything.
do
  local cooldowns = {}
  local function assert(value) return value end
  RegisterNetEvent('sast:E1.61:pay', function(amount)
    local src = source
    assert(type(amount) == 'number' and amount >= 1 and amount <= 100)
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.62 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Only an upper bound raises an error, so a negative amount passes.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.62:pay', function(amount)
    local src = source
    if type(amount) ~= 'number' or amount > 100 then error('too much') end
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.63 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A clamp whose upper bound the client also chooses does not bound the
-- amount.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E1.63:pay', function(amount, limit)
    local src = source
    local value = lib.math.clamp(amount, 1, limit)
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', value, 'pay')
  end)
end

-- @case id=E1.64 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Varargs read into locals are client data.
do
  RegisterNetEvent('sast:E1.64:varargLocals', function(...)
    local account, amount = ...
    exports.qbx_core:AddMoney(source, account, amount)
  end)
end

-- @case id=E1.65 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A helper's varargs carry the arguments its caller passed.
do
  local function pay(src, ...)
    local amount = select(1, ...)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end
  RegisterNetEvent('sast:E1.65:varargHelper', function(value)
    pay(source, value)
  end)
end

-- @case id=E1.66 class=1 expect=clean rule=client-value-to-sink
-- A helper's varargs filled with server values are server data.
do
  local function pay(src, ...)
    local amount = select(1, ...)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end
  RegisterNetEvent('sast:E1.66:serverVararg', function(...)
    pay(source, Config.jobReward)
  end)
end

-- @case id=E1.67 class=1 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- A helper that raises an error unless the amount is in range validates
-- the caller's amount.
do
  local cooldowns = {}
  local function validateAmount(value)
    if type(value) ~= 'number' or value < 1 or value > 100 then
      error('invalid amount')
    end
  end
  RegisterNetEvent('sast:E1.67:pay', function(amount)
    local src = source
    validateAmount(amount)
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.68 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The helper clamps its own copy, which leaves the caller's amount as the
-- client sent it.
do
  local cooldowns = {}
  local function validateAmount(value)
    value = math.max(1, math.min(value, 100))
  end
  RegisterNetEvent('sast:E1.68:pay', function(amount)
    local src = source
    validateAmount(amount)
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.69 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The helper returns early on valid input and only logs invalid input, so
-- the caller continues either way.
do
  local cooldowns = {}
  local function validateAmount(value)
    if type(value) == 'number' and value >= 1 and value <= 100 then return end
    print('invalid amount')
  end
  RegisterNetEvent('sast:E1.69:pay', function(amount)
    local src = source
    validateAmount(amount)
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=E1.70 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A global helper declared in a configuration branch is followed: if the
-- branch did not run, the call fails instead.
do
  if Config.enablePayouts then
    function SastPayE170(src, amount)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end
  end
  RegisterNetEvent('sast:E1.70:conditionalHelper', function(amount)
    SastPayE170(source, amount)
  end)
end

-- @case id=E1.71 class=1 expect=detect rule=client-value-to-sink severity=HIGH
-- A transaction statement in the `{ query, parameters }` form writes the
-- client's value to the money column.
do
  RegisterNetEvent('sast:E1.71:txObject', function(money)
    MySQL.transaction({
      { query = 'UPDATE players SET money = ? WHERE citizenid = ?', parameters = { money, 'abc' } }
    })
  end)
end

-- @case id=E1.72 class=1 expect=detect rule=client-value-to-sink severity=HIGH
-- The pair form `{ sql, params }`.
do
  RegisterNetEvent('sast:E1.72:txPair', function(job)
    MySQL.transaction({ { 'UPDATE users SET job = ? WHERE identifier = ?', { job, 'license:abc' } } })
  end)
end

-- @case id=E1.73 class=1 expect=detect rule=client-value-to-sink severity=HIGH
-- Plain statements share the parameters of the second argument.
do
  RegisterNetEvent('sast:E1.73:txShared', function(money)
    MySQL.transaction({ 'UPDATE players SET money = @money WHERE citizenid = @id' }, {
      ['@money'] = money,
      ['@id'] = 'abc'
    })
  end)
end

-- @case id=E1.74 class=1 expect=clean rule=client-value-to-sink
-- A transaction that writes the client's value only to columns no policy
-- declares sensitive.
do
  RegisterNetEvent('sast:E1.74:txSkin', function(skin)
    MySQL.transaction({
      { query = 'UPDATE playerskins SET skin = ? WHERE citizenid = ?', values = { skin, 'abc' } }
    })
  end)
end

-- @case id=E1.75 class=1 expect=clean rule=client-value-to-sink
-- Both definitions of a branch-declared helper pay server amounts.
do
  if Config.useBank then
    function SastPayE175(src, amount)
      exports.qbx_core:AddMoney(src, 'bank', Config.jobReward)
    end
  else
    function SastPayE175(src, amount)
      exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    end
  end
  RegisterNetEvent('sast:E1.75:twoServerDefinitions', function(amount)
    SastPayE175(source, amount)
  end)
end

-- @case id=E1.76 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A file-level definition replaced in a configuration branch: the call
-- may reach either.
do
  function SastPayE176(src, amount)
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end
  if Config.customPay then
    function SastPayE176(src, amount)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end
  end
  RegisterNetEvent('sast:E1.76:overriddenInBranch', function(amount)
    SastPayE176(source, amount)
  end)
end

-- Class 2: client-controlled identity

-- @case id=E2.01 class=2 expect=detect rule=client-identity severity=HIGH
-- The client chooses the recipient of a fixed payment.
do
  RegisterNetEvent('sast:E2.01:giveTo', function(target)
    exports.qbx_core:AddMoney(target, 'cash', 100, 'gift')
  end)
end

-- @case id=E2.02 class=2 expect=detect rule=client-identity severity=HIGH
-- The recipient is inside a client-supplied table.
do
  RegisterNetEvent('sast:E2.02:giveToData', function(data)
    exports.qbx_core:AddMoney(data.target, 'cash', 100, 'gift')
  end)
end

-- @case id=E2.03 class=2 expect=clean rule=client-identity strict=yes
-- Trusted source, fixed amount, server job check, and cooldown.
do
  local cd = {}
  RegisterNetEvent('sast:E2.03:paySelf', function()
    local src = source
    local player = exports.qbx_core:GetPlayer(src)
    if not player or player.PlayerData.job.name ~= 'police' then return end
    if (cd[src] or 0) > GetGameTimer() then return end
    cd[src] = GetGameTimer() + 60000
    exports.qbx_core:AddMoney(src, 'cash', 100, 'salary')
  end)
end

-- @case id=E2.04 class=2 expect=detect rule=client-identity severity=HIGH
-- Detection must not depend on the parameter being named src.
do
  RegisterNetEvent('sast:E2.04:givePlayerId', function(playerId)
    exports.qbx_core:AddMoney(playerId, 'cash', 100, 'gift')
  end)
end

-- @case id=E2.05 class=2 expect=detect rule=client-identity severity=HIGH
-- tonumber does not remove client control.
do
  RegisterNetEvent('sast:E2.05:giveToNumber', function(target)
    local id = tonumber(target)
    if not id then return end
    exports.qbx_core:AddMoney(id, 'cash', 100, 'gift')
  end)
end

-- @case id=E2.06 class=2 expect=detect rule=client-identity severity=HIGH
-- A player method on a player looked up from a client-selected identity.
do
  RegisterNetEvent('sast:E2.06:giveToLookup', function(target)
    local player = exports.qbx_core:GetPlayer(tonumber(target))
    if not player then return end
    player.Functions.AddMoney('cash', 100, 'gift')
  end)
end

-- @case id=E2.07 class=2 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Both the looked-up recipient and the amount come from the client.
do
  RegisterNetEvent('sast:E2.07:giveAmountToLookup', function(target, amount)
    local player = exports.qbx_core:GetPlayer(target)
    player.Functions.AddMoney('bank', amount)
  end)
end

-- @case id=E2.08 class=2 expect=clean rule=client-identity strict=yes
-- Reading a client-selected player without a sensitive operation.
do
  RegisterNetEvent('sast:E2.08:inspectLookup', function(target)
    local player = exports.qbx_core:GetPlayer(target)
    if not player then return end
    TriggerClientEvent('sast:E2.08:name', source, player.PlayerData.charinfo.firstname)
  end)
end

-- @case id=E2.09 class=2 expect=detect rule=client-identity severity=HIGH
-- The client chooses which player receives the weapon.
do
  RegisterNetEvent('sast:E2.09:weaponToTarget', function(target)
    GiveWeaponToPed(GetPlayerPed(target), 'WEAPON_PISTOL', 50, false, true)
  end)
end

-- @case id=E2.10 class=2 expect=clean rule=stale-source
-- `source` read before the handler waits is the triggering player.
do
  RegisterNetEvent('sast:E2.10:readBeforeWait', function()
    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
    Wait(1000)
  end)
end

-- @case id=E2.11 class=2 expect=clean rule=stale-source
-- A copy taken before the wait keeps naming the triggering player.
do
  RegisterNetEvent('sast:E2.11:copyBeforeWait', function()
    local src = source
    Wait(1000)
    exports.qbx_core:AddMoney(src, 'cash', Config.reward)
  end)
end

-- @case id=E2.12 class=2 expect=detect rule=stale-source severity=MEDIUM
-- Citizen.Await yields like Wait.
do
  RegisterNetEvent('sast:E2.12:afterAwait', function()
    local result = Citizen.Await(promise.new())
    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
  end)
end

-- @case id=E2.13 class=2 expect=detect rule=stale-source severity=MEDIUM
-- A deferred callback runs after the handler returns.
do
  RegisterNetEvent('sast:E2.13:inDeferredCallback', function()
    SetTimeout(1000, function()
      exports.qbx_core:AddMoney(source, 'cash', Config.reward)
    end)
  end)
end

-- @case id=E2.14 class=2 expect=clean rule=stale-source
-- A copy captured before the callback is created is safe inside it.
do
  RegisterNetEvent('sast:E2.14:capturedCopy', function()
    local src = source
    SetTimeout(1000, function()
      exports.qbx_core:AddMoney(src, 'cash', Config.reward)
    end)
  end)
end

-- @case id=E2.15 class=2 expect=detect rule=stale-source severity=MEDIUM
-- A database await yields too.
do
  RegisterNetEvent('sast:E2.15:afterQueryAwait', function()
    local rows = MySQL.query.await('SELECT 1')
    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
  end)
end

-- @case id=E2.16 class=2 expect=detect rule=stale-source severity=MEDIUM
-- In a loop that waits, the next iteration reads `source` after the wait.
do
  RegisterNetEvent('sast:E2.16:loopWait', function()
    for _ = 1, 3 do
      exports.qbx_core:AddMoney(source, 'cash', Config.reward)
      Wait(1000)
    end
  end)
end

-- @case id=E2.17 class=2 expect=clean rule=stale-source
-- A branch that waits and returns does not reach the read after it.
do
  RegisterNetEvent('sast:E2.17:waitThenReturn', function(flag)
    if flag then
      Wait(1000)
      return
    end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
  end)
end

-- @case id=E2.18 class=2 expect=detect rule=stale-source severity=MEDIUM
-- A branch that may wait makes the read after it stale.
do
  RegisterNetEvent('sast:E2.18:maybeWait', function(flag)
    if flag then
      Wait(1000)
    end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
  end)
end

-- @case id=E2.19 class=2 expect=detect rule=stale-source severity=MEDIUM
-- A helper that waits makes the read after its call stale.
do
  local function pause()
    Wait(1000)
  end
  RegisterNetEvent('sast:E2.19:helperWait', function()
    pause()
    exports.qbx_core:AddMoney(source, 'cash', Config.reward)
  end)
end

-- @case id=E2.20 class=2 expect=detect rule=client-identity severity=MEDIUM
-- The client chooses whose state bag changes.
do
  RegisterNetEvent('sast:E2.20:otherPlayerState', function(target)
    Player(target).state:set('cuffed', true, true)
  end)
end

-- @case id=E2.21 class=2 expect=detect rule=client-entity severity=MEDIUM
-- A native redefined only in a debug branch may still be the native.
do
  if Config.debug then
    function DeleteEntity(entity) print('delete', entity) end
  end
  RegisterNetEvent('sast:E2.21:conditionalNative', function(netId)
    DeleteEntity(NetworkGetEntityFromNetworkId(netId))
  end)
end

-- Class 3: missing authorization

-- @case id=E3.01 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- Weapon grant without a job, permission, or state check.
do
  RegisterNetEvent('sast:E3.01:giveWeapon', function()
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.02 class=3 expect=clean rule=missing-authorization
-- Legitimate job guard based on server player data.
do
  RegisterNetEvent('sast:E3.02:giveWeaponJob', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player or player.PlayerData.job.name ~= 'police' then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.03 class=3 expect=clean rule=missing-authorization
-- ACE permission guard.
do
  RegisterNetEvent('sast:E3.03:giveWeaponAce', function()
    if not IsPlayerAceAllowed(source, 'sast.giveweapon') then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.21 class=3 expect=clean rule=missing-authorization
-- An ACE check before the closure guards the grant inside it.
do
  RegisterNetEvent('sast:E3.21:aceThenCallback', function()
    local src = source
    if not IsPlayerAceAllowed(src, 'sast.giveweapon') then return end
    MySQL.query('SELECT 1', {}, function()
      exports.ox_inventory:AddItem(src, 'weapon_pistol', 1)
    end)
  end)
end

-- @case id=E3.22 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- A grant inside a closure needs the same authorization as one outside.
do
  RegisterNetEvent('sast:E3.22:callbackGrant', function()
    local src = source
    MySQL.query('SELECT 1', {}, function()
      exports.ox_inventory:AddItem(src, 'weapon_pistol', 1)
    end)
  end)
end

-- @case id=E3.23 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- An ACE check inside one closure does not guard a grant in another.
do
  RegisterNetEvent('sast:E3.23:checkInOtherClosure', function()
    local src = source
    SetTimeout(0, function()
      if not IsPlayerAceAllowed(src, 'sast.giveweapon') then return end
    end)
    exports.ox_inventory:AddItem(src, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.24 class=3 expect=clean rule=missing-authorization
-- A module method that returns an ACE check guards the grant.
do
  local Perms = {}
  function Perms:isAdmin(src)
    return IsPlayerAceAllowed(src, 'sast.giveweapon')
  end
  RegisterNetEvent('sast:E3.24:moduleGuard', function()
    if not Perms:isAdmin(source) then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.25 class=3 expect=clean rule=missing-authorization
-- An ACE check before TriggerEvent guards the local handler it runs.
do
  AddEventHandler('sast:E3.25:grant', function(target)
    exports.ox_inventory:AddItem(target, 'weapon_pistol', 1)
  end)
  RegisterNetEvent('sast:E3.25:aceThenTrigger', function()
    if not IsPlayerAceAllowed(source, 'sast.giveweapon') then return end
    TriggerEvent('sast:E3.25:grant', source)
  end)
end

-- @case id=E3.26 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- Without a check, the grant in the local handler is unauthorized.
do
  AddEventHandler('sast:E3.26:grant', function(target)
    exports.ox_inventory:AddItem(target, 'weapon_pistol', 1)
  end)
  RegisterNetEvent('sast:E3.26:trigger', function()
    TriggerEvent('sast:E3.26:grant', source)
  end)
end

-- @case id=E3.27 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- Any player may run an unrestricted command.
do
  RegisterCommand('sastgun', function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end, false)
end

-- @case id=E3.28 class=3 expect=clean rule=missing-authorization
-- Code inside a console branch runs only for the server console.
do
  RegisterCommand('sastconsolegun', function(source)
    if source == 0 then
      exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
    end
  end, false)
end

-- @case id=E3.29 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- A weapon native with server values still needs an authorization guard.
do
  RegisterNetEvent('sast:E3.29:nativeWeapon', function()
    GiveWeaponToPed(GetPlayerPed(source), 'WEAPON_PISTOL', 50, false, true)
  end)
end

-- @case id=E3.30 class=3 expect=clean rule=missing-authorization
-- An ACE check authorizes the weapon native.
do
  RegisterNetEvent('sast:E3.30:aceNativeWeapon', function()
    if not IsPlayerAceAllowed(source, 'sast.giveweapon') then return end
    GiveWeaponToPed(GetPlayerPed(source), 'WEAPON_PISTOL', 50, false, true)
  end)
end

-- @case id=E3.04 class=3 expect=detect rule=guard-on-client-data severity=HIGH
-- A client-supplied flag cannot authorize this grant.
do
  RegisterNetEvent('sast:E3.04:giveWeaponClientFlag', function(data)
    if data.isPolice then
      exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
    end
  end)
end

-- @case id=E3.05 class=3 expect=detect rule=missing-authorization severity=HIGH
-- Administrative action without permission against a client-selected target.
do
  RegisterNetEvent('sast:E3.05:kick', function(target)
    DropPlayer(target, 'kicked')
  end)
end

-- @case id=E3.06 class=3 expect=clean rule=client-value-to-sink strict=yes
-- Public shop: server catalog and checked payment authorize the grant without ACE.
do
  RegisterNetEvent('sast:E3.06:buyItem', function(item)
    local src = source
    local player = exports.qbx_core:GetPlayer(src)
    if not player then return end
    local price = Config.prices[item]
    if not price then return end
    if not player.Functions.RemoveMoney('cash', price) then return end
    exports.ox_inventory:AddItem(src, item, 1)
  end)
end

-- @case id=E3.07 class=3 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A catalog lookup alone does not prove payment.
do
  RegisterNetEvent('sast:E3.07:freeCatalogItem', function(item)
    local price = Config.prices[item]
    if not price then return end
    exports.ox_inventory:AddItem(source, item, 1)
  end)
end

-- @case id=E3.08 class=3 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Ignoring RemoveMoney success allows failed payments.
do
  RegisterNetEvent('sast:E3.08:uncheckedPayment', function(item)
    local player = exports.qbx_core:GetPlayer(source)
    local price = Config.prices[item]
    if not price then return end
    player.Functions.RemoveMoney('cash', price)
    exports.ox_inventory:AddItem(source, item, 1)
  end)
end

-- @case id=E3.09 class=3 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Charging a client-selected price does not validate the item.
do
  RegisterNetEvent('sast:E3.09:clientPrice', function(item, price)
    local player = exports.qbx_core:GetPlayer(source)
    if not player.Functions.RemoveMoney('cash', price) then return end
    exports.ox_inventory:AddItem(source, item, 1)
  end)
end

-- @case id=E3.10 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- Rewriting the job before checking it does not prove permission.
do
  RegisterNetEvent('sast:E3.10:forgedJob', function()
    local player = exports.qbx_core:GetPlayer(source)
    player.PlayerData.job.name = 'police'
    if player.PlayerData.job.name ~= 'police' then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.11 class=3 expect=clean rule=guard-on-client-data
-- The client request cannot bypass the ACE check in an and branch.
do
  RegisterNetEvent('sast:E3.11:aceAndRequest', function(requested)
    if IsPlayerAceAllowed(source, 'sast.giveweapon') and requested then
      exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
    end
  end)
end

-- @case id=E3.12 class=3 expect=detect rule=guard-on-client-data severity=HIGH
-- The or branch lets the client bypass ACE.
do
  RegisterNetEvent('sast:E3.12:aceOrRequest', function(requested)
    if IsPlayerAceAllowed(source, 'sast.giveweapon') or requested then
      exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
    end
  end)
end

-- @case id=E3.13 class=3 expect=clean rule=client-value-to-sink strict=yes
-- The elseif chain grants the item only when the price exists and payment succeeds.
do
  RegisterNetEvent('sast:E3.13:paidElseif', function(item)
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
end

-- @case id=E3.14 class=3 expect=detect rule=client-value-to-sink severity=CRITICAL
-- This branch grants the item when payment fails.
do
  RegisterNetEvent('sast:E3.14:unpaidElseif', function(item)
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
end

-- @case id=E3.15 class=3 expect=clean rule=missing-authorization
-- An ACE guard wrapped in a same-file helper.
do
  local function canGiveWeapons(src)
    return IsPlayerAceAllowed(src, 'sast.giveweapon')
  end
  RegisterNetEvent('sast:E3.15:giveWeaponAceHelper', function()
    if not canGiveWeapons(source) then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.16 class=3 expect=clean rule=missing-authorization
-- A job guard wrapped in a helper that looks the player up first.
do
  local function isPolice(src)
    local player = exports.qbx_core:GetPlayer(src)
    if not player then return false end
    return player.PlayerData.job.name == 'police'
  end
  RegisterNetEvent('sast:E3.16:giveWeaponJobHelper', function()
    if not isPolice(source) then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.17 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- The helper can return true without checking anything.
do
  local function canGiveWeapons(src)
    if Config.openArmory then return true end
    return IsPlayerAceAllowed(src, 'sast.giveweapon')
  end
  RegisterNetEvent('sast:E3.17:giveWeaponOpenHelper', function()
    if not canGiveWeapons(source) then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.18 class=3 expect=detect rule=guard-on-client-data severity=HIGH
-- The helper checks a player the client names, not the caller.
do
  local function canGiveWeapons(src)
    return IsPlayerAceAllowed(src, 'sast.giveweapon')
  end
  RegisterNetEvent('sast:E3.18:giveWeaponClientId', function(playerId)
    if not canGiveWeapons(playerId) then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.19 class=3 expect=clean rule=missing-authorization
-- A job type check, such as law enforcement, from server player data.
do
  RegisterNetEvent('sast:E3.19:giveWeaponJobType', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player or player.PlayerData.job.type ~= 'leo' then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.20 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- A job grade alone names no job, so it authorizes nothing.
do
  RegisterNetEvent('sast:E3.20:giveWeaponGrade', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player or player.PlayerData.job.grade.level < 2 then return end
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end)
end

-- @case id=E3.31 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- A permission helper declared in a branch may not be the function called,
-- so it proves no authorization.
do
  if Config.useAce then
    function SastIsAdminE331(src) return IsPlayerAceAllowed(src, 'fxsec.admin') end
  end
  RegisterNetEvent('sast:E3.31:conditionalGuard', function()
    if not SastIsAdminE331(source) then return end
    GiveWeaponToPed(GetPlayerPed(source), 'WEAPON_PISTOL', 50, false, true)
  end)
end

-- @case id=E3.32 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- A permission helper replaced in a debug branch: the call may reach the
-- replacement, so it proves no authorization.
do
  function SastIsAdminE332(src) return IsPlayerAceAllowed(src, 'fxsec.admin') end
  if Config.debug then
    function SastIsAdminE332(src) return true end
  end
  RegisterNetEvent('sast:E3.32:overriddenGuard', function()
    if not SastIsAdminE332(source) then return end
    GiveWeaponToPed(GetPlayerPed(source), 'WEAPON_PISTOL', 50, false, true)
  end)
end

-- @case id=E3.33 class=3 expect=detect rule=missing-authorization severity=MEDIUM
-- A helper that raises without ACE, replaced in a debug branch by one that
-- checks nothing: the guard holds only after one of the definitions.
do
  function SastRequireAdminE333(src)
    if not IsPlayerAceAllowed(src, 'fxsec.admin') then error('denied') end
  end
  if Config.debug then
    function SastRequireAdminE333(src) end
  end
  RegisterNetEvent('sast:E3.33:overriddenRequire', function()
    SastRequireAdminE333(source)
    GiveWeaponToPed(GetPlayerPed(source), 'WEAPON_PISTOL', 50, false, true)
  end)
end

-- @case id=E3.34 class=3 expect=clean rule=missing-authorization
-- Both definitions raise without ACE.
do
  function SastRequireAdminE334(src)
    if not IsPlayerAceAllowed(src, 'fxsec.admin') then error('denied') end
  end
  if Config.strict then
    function SastRequireAdminE334(src)
      if not IsPlayerAceAllowed(src, 'fxsec.owner') then error('denied') end
    end
  end
  RegisterNetEvent('sast:E3.34:bothRequire', function()
    SastRequireAdminE334(source)
    GiveWeaponToPed(GetPlayerPed(source), 'WEAPON_PISTOL', 50, false, true)
  end)
end

-- Class 4: unguarded rewards

-- @case id=E4.01 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Fixed reward from anywhere with no replay control.
do
  RegisterNetEvent('sast:E4.01:deliveryDone', function()
    exports.qbx_core:AddMoney(source, 'cash', 250, 'delivery')
  end)
end

-- @case id=E4.02 class=4 expect=clean rule=unguarded-reward
-- Server-derived proximity and cooldown.
do
  local cd = {}
  RegisterNetEvent('sast:E4.02:deliveryDoneGuarded', function()
    local src = source
    local coords = GetEntityCoords(GetPlayerPed(src))
    if #(coords - Config.zone) > 5.0 then return end
    if (cd[src] or 0) > GetGameTimer() then return end
    cd[src] = GetGameTimer() + 30000
    exports.qbx_core:AddMoney(src, 'cash', 250, 'delivery')
  end)
end

-- @case id=E4.03 class=4 expect=ambiguous rule=unguarded-reward max=MEDIUM hard=yes
-- Server state machine with an unvalidated start event.
do
  local active = {}
  RegisterNetEvent('sast:E4.03:deliveryStart', function()
    active[source] = true
  end)
  RegisterNetEvent('sast:E4.03:deliveryFinish', function()
    local src = source
    if not active[src] then return end
    active[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', 250, 'delivery')
  end)
end

-- @case id=E4.04 class=4 expect=ambiguous rule=unguarded-reward max=MEDIUM
-- Cooldown limits frequency but allows claims from anywhere.
do
  local cd = {}
  RegisterNetEvent('sast:E4.04:deliveryCooldownOnly', function()
    local src = source
    if (cd[src] or 0) > GetGameTimer() then return end
    cd[src] = GetGameTimer() + 30000
    exports.qbx_core:AddMoney(src, 'cash', 250, 'delivery')
  end)
end

-- @case id=E4.05 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A configured amount remains farmable without state or a replay limit.
do
  RegisterNetEvent('sast:E4.05:freeConfiguredReward', function()
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'free')
  end)
end

-- @case id=E4.06 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Catalog price does not prove removal of the sold item.
do
  RegisterNetEvent('sast:E4.06:freeSale', function(item)
    local price = Config.prices[item]
    if not price then return end
    exports.qbx_core:AddMoney(source, 'cash', price, 'sell')
  end)
end

-- @case id=E4.07 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Job membership alone does not prevent repeated claims.
do
  RegisterNetEvent('sast:E4.07:jobOnlyReward', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player or player.PlayerData.job.name ~= 'trucker' then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'job')
  end)
end

-- @case id=E4.08 class=4 expect=clean rule=unguarded-reward
-- Administrative grant protected by ACE.
do
  RegisterNetEvent('sast:E4.08:adminGrant', function()
    if not IsPlayerAceAllowed(source, 'admin.reward') then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'admin')
  end)
end

-- @case id=E4.09 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Recreating cooldown storage on each call provides no limit.
do
  RegisterNetEvent('sast:E4.09:localCooldown', function()
    local cd = {}
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.10 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Replacing cooldown storage on each call resets the limit.
do
  local cd = {}
  RegisterNetEvent('sast:E4.10:reboundCooldown', function()
    cd = {}
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.11 class=4 expect=clean rule=unguarded-reward
-- The else branch preserves the proximity check polarity.
do
  local cd = {}
  RegisterNetEvent('sast:E4.11:nearbyElse', function()
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then
      return
    else
      if (cd[source] or 0) > GetGameTimer() then return end
      cd[source] = GetGameTimer() + 30000
      exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
    end
  end)
end

-- @case id=E4.12 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Reversing the comparison allows claims outside the zone.
do
  local cd = {}
  RegisterNetEvent('sast:E4.12:farElse', function()
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) < 5 then
      return
    else
      if (cd[source] or 0) > GetGameTimer() then return end
      cd[source] = GetGameTimer() + 30000
      exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
    end
  end)
end

-- @case id=E4.13 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Arithmetic on a configured reward does not prevent farming.
do
  RegisterNetEvent('sast:E4.13:configuredMath', function()
    exports.qbx_core:AddMoney(source, 'cash', Config.reward * 2, 'bonus')
  end)
end

-- @case id=E4.14 class=4 expect=clean rule=unguarded-reward
-- Zero is truthy in Lua, so the sink is unreachable.
do
  RegisterNetEvent('sast:E4.14:zeroReturn', function()
    if 0 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'unreachable')
  end)
end

-- @case id=E4.15 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Nil is falsey in Lua and does not block the reward.
do
  RegisterNetEvent('sast:E4.15:nilReturn', function()
    if nil then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'free')
  end)
end

-- @case id=E4.16 class=4 expect=clean rule=unguarded-reward
-- The reset path returns and cannot affect the paying path.
do
  local cd = {}
  RegisterNetEvent('sast:E4.16:returningReset', function()
    if GetGameTimer() > 0 then
      cd = {}
      return
    end
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.17 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The reset can reach the payment and allow repeats.
do
  local cd = {}
  RegisterNetEvent('sast:E4.17:continuingReset', function()
    if GetGameTimer() > 0 then cd = {} end
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.18 class=4 expect=detect rule=guard-on-client-data severity=HIGH
-- The client can send fresh cooldown storage on every call.
do
  RegisterNetEvent('sast:E4.18:clientCooldown', function(cd)
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.19 class=4 expect=detect rule=guard-on-client-data severity=HIGH
-- Player position is server-derived, but the client chooses the destination.
do
  local cd = {}
  RegisterNetEvent('sast:E4.19:clientZone', function(zone)
    if #(GetEntityCoords(GetPlayerPed(source)) - zone) > 5 then return end
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.20 class=4 expect=detect rule=guard-on-client-data severity=HIGH
-- Writing a client-selected zone into Config does not make it trusted.
do
  local cd = {}
  RegisterNetEvent('sast:E4.20:mutatedZone', function(zone)
    Config.zone = zone
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.21 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Mentioning server coordinates does not prove distance; this comparison uses zero.
do
  local cd = {}
  RegisterNetEvent('sast:E4.21:irrelevantCoords', function()
    local coords = GetEntityCoords(GetPlayerPed(source))
    if (coords and 0) > 5 then return end
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.22 class=4 expect=clean rule=unguarded-reward
-- A cooldown and a proximity check wrapped in a helper limit a fixed reward.
do
  local cd = {}
  local function isNearZone(src)
    return #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) <= 5
  end
  RegisterNetEvent('sast:E4.22:deliveryNearHelper', function()
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if not isNearZone(source) then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.23 class=4 expect=clean rule=unguarded-reward
-- Inclusive comparisons bound the distance and the cooldown too.
do
  local cd = {}
  RegisterNetEvent('sast:E4.23:deliveryInclusive', function()
    if (cd[source] or 0) >= GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if not (#(GetEntityCoords(GetPlayerPed(source)) - Config.zone) <= 5) then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.24 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A helper that tests the distance the wrong way round proves nothing.
do
  local cd = {}
  local function isFarFromZone(src)
    return #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) >= 5
  end
  RegisterNetEvent('sast:E4.24:deliveryFarHelper', function()
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    if not isFarFromZone(source) then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.25 class=4 expect=clean rule=unguarded-reward
-- Vdist between the player's position and a configured point bounds the distance.
do
  local cd = {}
  RegisterNetEvent('sast:E4.25:deliveryVdist', function()
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    local coords = GetEntityCoords(GetPlayerPed(source))
    local zone = Config.zone
    if Vdist(coords.x, coords.y, coords.z, zone.x, zone.y, zone.z) > 5.0 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.26 class=4 expect=clean rule=unguarded-reward
-- GetDistanceBetweenCoords with the configured point first.
do
  local cd = {}
  RegisterNetEvent('sast:E4.26:deliveryDistanceBetween', function()
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    local coords = GetEntityCoords(GetPlayerPed(source))
    local distance = GetDistanceBetweenCoords(Config.zone.x, Config.zone.y, Config.zone.z, coords.x, coords.y, coords.z, true)
    if distance < 5.0 then
      exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
    end
  end)
end

-- @case id=E4.27 class=4 expect=detect rule=guard-on-client-data severity=HIGH
-- Vdist to a point the client sends proves nothing.
do
  local cd = {}
  RegisterNetEvent('sast:E4.27:deliveryVdistClient', function(target)
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    local coords = GetEntityCoords(GetPlayerPed(source))
    if Vdist(coords.x, coords.y, coords.z, target.x, target.y, target.z) > 5.0 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.28 class=4 expect=clean rule=unguarded-reward
-- The distance is kept in a local before the check.
do
  local cd = {}
  RegisterNetEvent('sast:E4.28:deliveryDistanceLocal', function()
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    local dist = #(GetEntityCoords(GetPlayerPed(source)) - Config.zone)
    if dist > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.29 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A distance local reassigned before the check no longer holds a distance.
do
  local cd = {}
  RegisterNetEvent('sast:E4.29:deliveryDistanceReassigned', function()
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer() + 30000
    local dist = #(GetEntityCoords(GetPlayerPed(source)) - Config.zone)
    dist = 0
    if dist > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.30 class=4 expect=clean rule=unguarded-reward
-- os.time() is a server clock for a cooldown that stores its end.
do
  local cd = {}
  RegisterNetEvent('sast:E4.30:deliveryOsTime', function()
    if (cd[source] or 0) > os.time() then return end
    cd[source] = os.time() + 30
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.31 class=4 expect=clean rule=unguarded-reward
-- A cooldown that stores the last use and checks the time elapsed since.
do
  local lastUse = {}
  RegisterNetEvent('sast:E4.31:deliveryLastUse', function()
    local src = source
    if lastUse[src] and os.time() - lastUse[src] < 30 then return end
    lastUse[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.32 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The check reads an end time but the write stores the last use, so the
-- cooldown is never active.
do
  local cd = {}
  RegisterNetEvent('sast:E4.32:deliveryMixedCooldown', function()
    if (cd[source] or 0) > GetGameTimer() then return end
    cd[source] = GetGameTimer()
    if #(GetEntityCoords(GetPlayerPed(source)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(source, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.33 class=4 expect=clean rule=unguarded-reward
-- The cooldown check lives in a same-file helper.
do
  local lastUse = {}
  local function onCooldown(src)
    return lastUse[src] and os.time() - lastUse[src] < 30
  end
  RegisterNetEvent('sast:E4.33:deliveryCooldownHelper', function()
    local src = source
    if onCooldown(src) then return end
    lastUse[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.34 class=4 expect=clean rule=unguarded-reward
-- A helper that answers whether the player may act, with an early return.
do
  local lastUse = {}
  local function canUse(src)
    if not lastUse[src] then return true end
    return os.time() - lastUse[src] >= 30
  end
  RegisterNetEvent('sast:E4.34:deliveryCanUseHelper', function()
    local src = source
    if not canUse(src) then return end
    lastUse[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.35 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A helper that never reports a cooldown proves nothing.
do
  local lastUse = {}
  local function onCooldown(src)
    return false
  end
  RegisterNetEvent('sast:E4.35:deliveryNoCooldownHelper', function()
    local src = source
    if onCooldown(src) then return end
    lastUse[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.36 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The start event has no cooldown, so start and finish can be repeated.
do
  local ActiveJobs = {}
  RegisterNetEvent('sast:E4.36:start', function()
    ActiveJobs[source] = true
  end)
  RegisterNetEvent('sast:E4.36:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.37 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The finish event never clears the entry, so it pays again and again.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.37:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.37:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.38 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A wait between the check and the clear lets a second finish pass the
-- check too.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.38:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.38:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    Wait(5000)
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.39 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The table is handed to an export, which may set entries the scan cannot
-- see.
do
  local ActiveJobs, lastStart = {}, {}
  exports('getActiveJobs', function() return ActiveJobs end)
  RegisterNetEvent('sast:E4.39:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.39:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.40 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A thread also sets entries, and no handler analysis covers it.
do
  local ActiveJobs, lastStart = {}, {}
  CreateThread(function()
    for _, id in ipairs(GetPlayers()) do ActiveJobs[tonumber(id)] = true end
  end)
  RegisterNetEvent('sast:E4.40:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.40:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.41 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The start event arms the job of a player the client names.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.41:start', function(target)
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[target] = true
  end)
  RegisterNetEvent('sast:E4.41:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.42 class=4 expect=clean rule=unguarded-reward
-- Stages: a protected start arms the pickup, and the pickup arms the
-- delivery, each consumed once.
do
  local ActiveJobs, Pickups, lastStart = {}, {}, {}
  RegisterNetEvent('sast:E4.42:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.42:pickup', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    Pickups[src] = true
  end)
  RegisterNetEvent('sast:E4.42:deliver', function()
    local src = source
    if Pickups[src] ~= nil then
      Pickups[src] = nil
      exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    end
  end)
end

-- @case id=E4.43 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The finish event arms its own table again, so it pays without a new
-- start.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.43:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.43:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    ActiveJobs[src] = true
  end)
end

-- @case id=E4.44 class=4 expect=clean rule=unguarded-reward
-- An entry checked with `== true` inside the branch is consumed before
-- the item grant.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.44:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.44:finish', function()
    local src = source
    if ActiveJobs[src] == true then
      ActiveJobs[src] = false
      exports.ox_inventory:AddItem(src, 'money', 500)
    end
  end)
end

-- @case id=E4.45 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Clearing the entry on only one branch leaves the other able to repeat.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.45:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.45:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    if math.random(1, 2) == 1 then ActiveJobs[src] = nil end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.46 class=4 expect=clean rule=unguarded-reward
-- An asserted ACE check protects the reward like an early return does.
do
  RegisterNetEvent('sast:E4.46:adminBonus', function()
    assert(IsPlayerAceAllowed(source, 'fxsec.bonus'), 'not allowed')
    exports.qbx_core:AddMoney(source, 'cash', 500)
  end)
end

-- @case id=E4.47 class=4 expect=clean rule=unguarded-reward
-- The entry read into a local and checked there.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.47:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.47:finish', function()
    local src = source
    local job = ActiveJobs[src]
    if not job then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.48 class=4 expect=clean rule=unguarded-reward
-- Reading a field of the entry raises an error when it is missing, so the
-- stage check proves the entry exists.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.48:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = { stage = 2 }
  end)
  RegisterNetEvent('sast:E4.48:finish', function()
    local src = source
    if ActiveJobs[src].stage ~= 2 then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.49 class=4 expect=clean rule=unguarded-reward
-- The entry is cleared right after the reward, with nothing in between
-- that could let the event run again.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.49:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.49:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    ActiveJobs[src] = nil
  end)
end

-- @case id=E4.50 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A wait between the reward and the clear lets another finish pay too.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.50:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.50:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    Wait(1000)
    ActiveJobs[src] = nil
  end)
end

-- @case id=E4.51 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- One path returns after the reward without clearing the entry.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.51:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.51:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    if math.random(1, 2) == 1 then return end
    ActiveJobs[src] = nil
  end)
end

-- @case id=E4.52 class=4 expect=clean rule=unguarded-reward
-- A helper with no early return clears the entry.
do
  local ActiveJobs, lastStart = {}, {}
  local function finishJob(src) ActiveJobs[src] = nil end
  RegisterNetEvent('sast:E4.52:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.52:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    finishJob(src)
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.53 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A helper that may return before clearing the entry.
do
  local ActiveJobs, lastStart = {}, {}
  local function finishJob(src)
    if math.random(1, 2) == 1 then return end
    ActiveJobs[src] = nil
  end
  RegisterNetEvent('sast:E4.53:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.53:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    finishJob(src)
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.54 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A failed assertion after the reward leaves the entry set.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.54:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.54:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    assert(GetPlayerPed(src) ~= 0, 'no ped')
    ActiveJobs[src] = nil
  end)
end

-- @case id=E4.55 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- A start that only charges a fee is not a guard: a reward larger than the
-- fee is profit on every run, which is a business decision to review.
do
  local ActiveJobs = {}
  RegisterNetEvent('sast:E4.55:start', function()
    local src = source
    if not exports.qbx_core:RemoveMoney(src, 'cash', 100) then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.55:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=E4.56 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- Checking the entry again after a wait does not help: while this event
-- waited, another finish could pass the first check and pay too.
do
  local ActiveJobs, lastStart = {}, {}
  RegisterNetEvent('sast:E4.56:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('sast:E4.56:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
    Wait(1000)
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
  end)
end

-- @case id=E4.57 class=4 expect=clean rule=unguarded-reward
-- A helper that raises an error unless the player holds an ACE protects
-- what follows its call.
do
  local function ensureAllowed(src)
    if not IsPlayerAceAllowed(src, 'fxsec.bonus') then error('not allowed') end
  end
  RegisterNetEvent('sast:E4.57:adminBonus', function()
    ensureAllowed(source)
    exports.qbx_core:AddMoney(source, 'cash', 500)
  end)
end

-- @case id=E4.58 class=4 expect=clean rule=unguarded-reward
-- An end-time cooldown that also passes a player who never had one.
do
  local cd = {}
  RegisterNetEvent('sast:E4.58:delivery', function()
    local src = source
    if cd[src] and cd[src] > os.time() then return end
    cd[src] = os.time() + 600
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.reward, 'delivery')
  end)
end

-- @case id=E4.59 class=4 expect=detect rule=unguarded-reward severity=MEDIUM
-- The comparison is backwards: it stops players whose cooldown ended.
do
  local cd = {}
  RegisterNetEvent('sast:E4.59:delivery', function()
    local src = source
    if cd[src] and cd[src] < os.time() then return end
    cd[src] = os.time() + 600
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5 then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.reward, 'delivery')
  end)
end

-- Class 5: other sinks

-- @case id=E5.01 class=5 expect=detect rule=sqli severity=CRITICAL
-- SQL query built by concatenating client input.
do
  RegisterNetEvent('sast:E5.01:lookupPlate', function(plate)
    local rows = MySQL.query.await('SELECT * FROM player_vehicles WHERE plate = "' .. plate .. '"')
  end)
end

-- @case id=E5.02 class=5 expect=clean rule=sqli
-- Parameterized query.
do
  RegisterNetEvent('sast:E5.02:lookupPlateSafe', function(plate)
    local rows = MySQL.query.await('SELECT * FROM player_vehicles WHERE plate = ?', { plate })
  end)
end

-- @case id=E5.03 class=5 expect=detect rule=sqli severity=CRITICAL
-- SQL query built with string.format.
do
  RegisterNetEvent('sast:E5.03:lookupCitizen', function(cid)
    local q = string.format("SELECT * FROM players WHERE citizenid = '%s'", cid)
    MySQL.query.await(q)
  end)
end

-- @case id=E5.04 class=5 expect=detect rule=client-controlled-command severity=CRITICAL
-- Executes a client-selected command on the server.
do
  RegisterNetEvent('sast:E5.04:runCmd', function(cmd)
    ExecuteCommand(cmd)
  end)
end

-- @case id=E5.05 class=5 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The client chooses the granted item.
do
  RegisterNetEvent('sast:E5.05:getItem', function(item)
    exports.ox_inventory:AddItem(source, item, 1)
  end)
end

-- @case id=E5.06 class=5 expect=detect rule=client-controlled-url severity=HIGH
-- Server HTTP request to a client-selected URL.
do
  RegisterNetEvent('sast:E5.06:fetch', function(url)
    PerformHttpRequest(url, function(status, body) end, 'GET')
  end)
end

-- @case id=E5.07 class=5 expect=detect rule=client-controlled-file-path severity=CRITICAL
-- Client selects both the file path and its contents.
do
  RegisterNetEvent('sast:E5.07:saveFile', function(fileName, content)
    SaveResourceFile(GetCurrentResourceName(), fileName, content, -1)
  end)
end

-- @case id=E5.08 class=5 expect=detect rule=client-broadcast severity=INFO
-- A client message relayed to every player.
do
  RegisterNetEvent('sast:E5.08:shout', function(message)
    TriggerClientEvent('chat:addMessage', -1, { args = { GetPlayerName(source), message } })
  end)
end

-- @case id=E5.09 class=5 expect=clean rule=client-broadcast
-- Client data sent back to the player who sent it.
do
  RegisterNetEvent('sast:E5.09:echo', function(message)
    TriggerClientEvent('chat:addMessage', source, { args = { message } })
  end)
end

-- @case id=E5.10 class=5 expect=clean rule=client-broadcast
-- A server message to every player.
do
  RegisterNetEvent('sast:E5.10:announce', function()
    TriggerClientEvent('chat:addMessage', -1, { args = { 'Server', Config.motd } })
  end)
end

-- @case id=E5.11 class=5 expect=detect rule=sqli severity=CRITICAL
-- Client text concatenated into a statement of a transaction.
do
  RegisterNetEvent('sast:E5.11:txInjection', function(note)
    MySQL.transaction({
      "UPDATE players SET metadata = '" .. note .. "' WHERE citizenid = 'abc'"
    })
  end)
end

-- @case id=E5.12 class=5 expect=clean rule=sqli
-- A transaction whose statements bind the client value as a parameter.
do
  RegisterNetEvent('sast:E5.12:txParameters', function(note)
    MySQL.transaction({
      { query = 'UPDATE players SET charinfo = ? WHERE citizenid = ?', values = { note, 'abc' } }
    })
  end)
end

-- Class 6: callbacks

-- @case id=E6.01 class=6 expect=detect rule=client-value-to-sink severity=CRITICAL
-- ox_lib: source is trusted; amount comes from the client.
do
  lib.callback.register('sast:E6.01:pay', function(source, amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
    return true
  end)
end

-- @case id=E6.02 class=6 expect=clean rule=client-value-to-sink
-- ox_lib: the client selects a key; the amount comes from the server.
do
  lib.callback.register('sast:E6.02:paySafe', function(source, item)
    local price = Config.prices[item]
    if not price then return false end
    exports.qbx_core:AddMoney(source, 'cash', price, 'sell')
    return true
  end)
end

-- @case id=E6.03 class=6 expect=detect rule=client-identity severity=HIGH
-- ox_lib: the client supplies the recipient in the second parameter.
do
  lib.callback.register('sast:E6.03:giveTo', function(source, target)
    exports.qbx_core:AddMoney(target, 'cash', 100, 'gift')
    return true
  end)
end

-- @case id=E6.04 class=6 expect=detect rule=client-value-to-sink severity=CRITICAL
-- QBCore: cb is a callback function; later parameters come from the client.
do
  QBCore.Functions.CreateCallback('sast:E6.04:pay', function(source, cb, amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
    cb(true)
  end)
end

-- Class 7: registration and reachability

-- @case id=E7.01 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Split registration: RegisterNetEvent followed by AddEventHandler.
do
  RegisterNetEvent('sast:E7.01:paySplit')
  AddEventHandler('sast:E7.01:paySplit', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E7.02 class=7 expect=ambiguous rule=event-reachability max=LOW
-- AddEventHandler alone is not proven network-reachable in this file.
do
  AddEventHandler('sast:E7.02:localOnly', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'internal')
  end)
end

-- @case id=E7.03 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Legacy RegisterServerEvent registration.
do
  RegisterServerEvent('sast:E7.03:payLegacy')
  AddEventHandler('sast:E7.03:payLegacy', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E7.04 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL hard=yes
-- Named handler passed by reference.
do
  local function onPay(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end
  RegisterNetEvent('sast:E7.04:payNamed', onPay)
end

-- @case id=E7.05 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL hard=yes
-- Event name built from constants.
do
  local NAME = 'sast:E7.05:' .. 'payFolded'
  RegisterNetEvent(NAME, function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E7.06 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Registration occurs inside CreateThread.
do
  CreateThread(function()
    RegisterNetEvent('sast:E7.06:payInThread', function(amount)
      exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
    end)
  end)
end

-- @case id=E7.07 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- An event name built at runtime still exposes an inline handler.
do
  local resourceName = GetCurrentResourceName()
  RegisterNetEvent(resourceName .. ':E7.07:pay', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E7.08 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A split registration that spells the same runtime name in both calls.
do
  local resourceName = GetCurrentResourceName()
  RegisterNetEvent(resourceName .. ':E7.08:pay')
  AddEventHandler(resourceName .. ':E7.08:pay', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E7.09 class=7 expect=ambiguous rule=event-reachability max=LOW
-- AddEventHandler with a runtime name and no network registration stays
-- local-only.
do
  local resourceName = GetCurrentResourceName()
  AddEventHandler(resourceName .. ':E7.09:internal', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'internal')
  end)
end

-- @case id=E7.10 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Handlers kept in a table and registered in a pairs loop.
do
  local handlers = {
    ['sast:E7.10:payFromTable'] = function(amount)
      exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
    end,
  }
  for name, handler in pairs(handlers) do
    RegisterNetEvent(name, handler)
  end
end

-- @case id=E7.11 class=7 expect=clean rule=client-value-to-sink strict=yes
-- Every handler in the table is analyzed: this one pays a server price.
do
  local handlers = {
    sastE711Sell = function(item)
      local price = Config.prices[item]
      if not price then return end
      exports.qbx_core:RemoveMoney(source, 'cash', price, 'fee')
    end,
  }
  for name, handler in pairs(handlers) do
    RegisterNetEvent('sast:E7.11:' .. name, handler)
  end
end

-- @case id=E7.12 class=7 expect=ambiguous rule=event-reachability max=LOW
-- A loop with AddEventHandler only registers local events.
do
  local handlers = {
    ['sast:E7.12:internal'] = function(amount)
      exports.qbx_core:AddMoney(source, 'cash', amount, 'internal')
    end,
  }
  for name, handler in pairs(handlers) do
    AddEventHandler(name, handler)
  end
end

-- Class 8: client and server event graph

-- @case id=E8.01 class=8 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The client sends a literal, but the server still receives untrusted input.
do
  -- [client]
  TriggerServerEvent('sast:E8.01:pay', 1000)
  -- [server]
  RegisterNetEvent('sast:E8.01:pay', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E8.02 class=8 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The handler remains exposed without a legitimate client trigger.
do
  -- [server]
  RegisterNetEvent('sast:E8.02:payNoTrigger', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=E8.03 class=8 expect=ambiguous rule=event-reachability max=LOW
-- The client triggers an event with no server registration.
do
  -- [client]
  TriggerServerEvent('sast:E8.03:orphanTrigger', 1)
end

-- @case id=E8.04 class=8 expect=clean rule=client-value-to-sink
-- A handler in a client script is outside the server attack surface.
-- The manifest determines the script execution side.
do
  -- @side client
  RegisterNetEvent('sast:E8.04:teleport', function(coords)
    SetEntityCoords(PlayerPedId(), coords)
  end)
end

-- Class 9: clean references

-- @case id=E9.01 class=9 expect=clean rule=client-value-to-sink strict=yes
-- Server job, proximity, cooldown, configured amount, and trusted source.
do
  local cooldowns = {}
  RegisterNetEvent('sast:E9.01:collect', function()
    local src = source
    local player = exports.qbx_core:GetPlayer(src)
    if not player or player.PlayerData.job.name ~= 'trucker' then return end
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.zone) > 5.0 then return end
    local now = GetGameTimer()
    if (cooldowns[src] or 0) > now then return end
    cooldowns[src] = now + 30000
    exports.qbx_core:AddMoney(src, 'cash', Config.reward, 'collect')
  end)
end

-- @case id=E9.02 class=9 expect=clean rule=client-value-to-sink strict=yes
-- Callback returns configuration data without a sensitive sink.
do
  lib.callback.register('sast:E9.02:getPrice', function(source, item)
    return Config.prices[item]
  end)
end

-- Class 10: framework argument contracts

-- @case id=E10.01 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A trailing reason argument does not move the declared amount position.
do
  RegisterNetEvent('sast:E10.01:payWithReason', function(amount)
    local player = exports.qbx_core:GetPlayer(source)
    player.Functions.AddMoney('cash', amount, 'job-payment')
  end)
end

-- @case id=E10.02 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Player inventory methods take the item first and the amount second.
do
  RegisterNetEvent('sast:E10.02:fixedItemClientAmount', function(amount)
    local player = exports.qbx_core:GetPlayer(source)
    player.Functions.AddItem('bread', amount)
  end)
end

-- @case id=E10.03 class=10 expect=clean rule=client-identity strict=yes
-- Paid catalog grant through player methods on the paying player.
do
  RegisterNetEvent('sast:E10.03:buyWithPlayerMethods', function(item)
    local player = exports.qbx_core:GetPlayer(source)
    if not player then return end
    local price = Config.prices[item]
    if not price then return end
    if not player.Functions.RemoveMoney('cash', price, 'shop') then return end
    player.Functions.AddItem(item, 1)
  end)
end

-- @case id=E10.04 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A player method grant of a client-selected item without payment.
do
  RegisterNetEvent('sast:E10.04:freePlayerMethodItem', function(item)
    local player = exports.qbx_core:GetPlayer(source)
    player.Functions.AddItem(item, 1)
  end)
end

-- @case id=E10.05 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- The standard QBCore core object local keeps callback registration visible.
do
  local QBCore = exports['qb-core']:GetCoreObject()
  QBCore.Functions.CreateCallback('sast:E10.05:give', function(source, cb, item, count)
    local player = QBCore.Functions.GetPlayer(source)
    player.Functions.AddItem(item, count)
    cb(true)
  end)
end

-- @case id=E10.06 class=10 expect=clean rule=client-value-to-sink strict=yes
-- Another resource's GetCoreObject is not the QBCore object.
do
  local QBCore = exports['sast-other']:GetCoreObject()
  QBCore.Functions.CreateCallback('sast:E10.06:give', function(source, cb, item, count)
    exports.ox_inventory:AddItem(source, item, count)
  end)
end

-- @case id=E10.07 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- QBCore.Functions.GetPlayer is a player lookup.
do
  local QBCore = exports['qb-core']:GetCoreObject()
  RegisterNetEvent('sast:E10.07:sellFish', function(amount)
    local src = source
    local player = QBCore.Functions.GetPlayer(src)
    if not player then return end
    player.Functions.AddMoney('cash', amount)
  end)
end

-- @case id=E10.08 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- ESX player money method with a client amount.
do
  ESX = exports['es_extended']:getSharedObject()
  RegisterNetEvent('sast:E10.08:esxPay', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.addMoney(amount, 'job')
  end)
end

-- @case id=E10.09 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- ESX server callback registered through the shared object local.
do
  local ESX = exports.es_extended:getSharedObject()
  ESX.RegisterServerCallback('sast:E10.09:give', function(source, cb, item, count)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.addInventoryItem(item, count)
    cb(true)
  end)
end

-- @case id=E10.10 class=10 expect=clean rule=missing-authorization strict=yes
-- ESX job field on a server-side player authorizes a weapon grant.
do
  RegisterNetEvent('sast:E10.10:esxArmory', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    if not xPlayer or xPlayer.job.name ~= 'police' then return end
    xPlayer.addWeapon('weapon_pistol', 50)
  end)
end

-- @case id=E10.11 class=10 expect=detect rule=missing-authorization severity=MEDIUM
-- ESX weapon grant without a server-side authorization guard.
do
  RegisterNetEvent('sast:E10.11:esxFreeWeapon', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.addWeapon('weapon_pistol', 50)
  end)
end

-- @case id=E10.12 class=10 expect=clean rule=client-value-to-sink
-- A method name shared with ESX on a value that is not a looked-up player.
-- Not strict: `Bank` is a table no policy describes, so the client amount
-- passed to it is noted as an unresolved call.
do
  RegisterNetEvent('sast:E10.12:unrelatedMethod', function(amount)
    local ledger = Ledger.Open(source)
    ledger.addMoney(amount)
    Bank.addMoney(amount)
  end)
end

-- @case id=E10.13 class=10 expect=detect rule=client-identity severity=HIGH
-- ESX account payment to a client-selected player.
do
  RegisterNetEvent('sast:E10.13:esxGiveTo', function(target)
    local xTarget = ESX.GetPlayerFromId(target)
    xTarget.addAccountMoney('bank', 500)
  end)
end

-- @case id=E10.14 class=10 expect=clean rule=missing-authorization strict=yes
-- A declared framework permission check on the source authorizes moderation.
do
  RegisterNetEvent('sast:E10.14:qbKick', function()
    if not QBCore.Functions.HasPermission(source, 'admin') then return end
    DropPlayer(source, 'kicked by self-test')
  end)
end

-- @case id=E10.15 class=10 expect=detect rule=guard-on-client-data severity=HIGH
-- Checking the permission of a client-selected player authorizes nothing.
do
  RegisterNetEvent('sast:E10.15:qbKickByTarget', function(target)
    if not QBCore.Functions.HasPermission(target, 'admin') then return end
    DropPlayer(source, 'kicked')
  end)
end

-- @case id=E10.16 class=10 expect=detect rule=guard-on-client-data severity=HIGH
-- A permission name chosen by the client authorizes nothing.
do
  RegisterNetEvent('sast:E10.16:qbKickByLevel', function(level)
    if not QBCore.Functions.HasPermission(source, level) then return end
    DropPlayer(source, 'kicked')
  end)
end

-- @case id=E10.17 class=10 expect=clean rule=client-value-to-sink strict=yes
-- The catalog may be any server configuration table, including nested ones.
do
  RegisterNetEvent('sast:E10.17:buyFromNestedCatalog', function(item)
    local player = QBCore.Functions.GetPlayer(source)
    if not player then return end
    local price = Config.Shop.Items[item]
    if not price then return end
    if player.Functions.RemoveMoney('cash', price, 'shop') then
      player.Functions.AddItem(item, 1)
    end
  end)
end

-- @case id=E10.18 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A catalog table replaced with client data no longer validates the item.
do
  RegisterNetEvent('sast:E10.18:clientCatalog', function(item, catalog)
    local player = QBCore.Functions.GetPlayer(source)
    Config.Items = catalog
    local price = Config.Items[item]
    if not price then return end
    if player.Functions.RemoveMoney('cash', price) then
      player.Functions.AddItem(item, 1)
    end
  end)
end

-- @case id=E10.19 class=10 expect=ambiguous rule=client-value-to-sink max=LOW
-- An ACE-protected admin grant is reported for manual review, not as critical.
do
  RegisterNetEvent('sast:E10.19:adminGive', function(target, amount)
    if not IsPlayerAceAllowed(source, 'sast.admin') then return end
    exports.qbx_core:AddMoney(target, 'bank', amount, 'admin')
  end)
end

-- @case id=E10.20 class=10 expect=ambiguous rule=client-identity max=LOW
-- A declared framework permission check is a verified privilege too.
do
  RegisterNetEvent('sast:E10.20:adminGiveTo', function(target)
    if not QBCore.Functions.HasPermission(source, 'admin') then return end
    local player = QBCore.Functions.GetPlayer(target)
    player.Functions.AddMoney('bank', 5000)
  end)
end

-- @case id=E10.21 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A client flag can bypass the ACE check, so no privilege is verified.
do
  RegisterNetEvent('sast:E10.21:adminOrFlag', function(target, amount, isAdmin)
    if not (IsPlayerAceAllowed(source, 'sast.admin') or isAdmin) then return end
    exports.qbx_core:AddMoney(target, 'bank', amount, 'admin')
  end)
end

-- @case id=E10.22 class=10 expect=detect rule=sqli severity=CRITICAL
-- A privilege check does not make SQL injection acceptable.
do
  RegisterNetEvent('sast:E10.22:adminSearch', function(name)
    if not IsPlayerAceAllowed(source, 'sast.admin') then return end
    MySQL.query.await("SELECT * FROM players WHERE name = '" .. name .. "'")
  end)
end

-- @case id=E10.23 class=10 expect=detect rule=sqli severity=CRITICAL
-- oxmysql export call with SQL built from client input.
do
  RegisterNetEvent('sast:E10.23:oxExport', function(plate)
    exports.oxmysql:query_async('SELECT * FROM player_vehicles WHERE plate = "' .. plate .. '"')
  end)
end

-- @case id=E10.24 class=10 expect=detect rule=sqli severity=CRITICAL
-- Static bracket keys resolve to the same export.
do
  RegisterNetEvent('sast:E10.24:oxBracketExport', function(plate)
    exports['oxmysql']:query('SELECT * FROM player_vehicles WHERE plate = "' .. plate .. '"', {}, function() end)
  end)
end

-- @case id=E10.25 class=10 expect=clean rule=sqli strict=yes
-- Parameterized oxmysql export query.
do
  RegisterNetEvent('sast:E10.25:oxExportSafe', function(plate)
    exports.oxmysql:query('SELECT * FROM player_vehicles WHERE plate = ?', { plate })
  end)
end

-- @case id=E10.26 class=10 expect=detect rule=sqli severity=CRITICAL
-- mysql-async style API provided by the oxmysql library.
do
  RegisterNetEvent('sast:E10.26:asyncFetch', function(name)
    MySQL.Async.fetchAll("SELECT * FROM users WHERE name = '" .. name .. "'", {}, function() end)
  end)
end

-- @case id=E10.27 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- Bracket-indexed inventory export with a client-selected item.
do
  RegisterNetEvent('sast:E10.27:bracketInventory', function(item)
    exports['ox_inventory']:AddItem(source, item, 1)
  end)
end

-- @case id=E10.28 class=10 expect=clean rule=missing-authorization strict=yes
-- ESX job getter on the source player authorizes a weapon grant.
do
  RegisterNetEvent('sast:E10.28:esxGetterArmory', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    if not xPlayer or xPlayer.getJob().name ~= 'police' then return end
    xPlayer.addWeapon('weapon_pistol', 50)
  end)
end

-- @case id=E10.29 class=10 expect=detect rule=missing-authorization severity=MEDIUM
-- A job getter after the handler replaced the job table authorizes nothing.
do
  RegisterNetEvent('sast:E10.29:esxForgedJob', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.job = { name = 'police' }
    if xPlayer.getJob().name ~= 'police' then return end
    xPlayer.addWeapon('weapon_pistol', 50)
  end)
end

-- @case id=E10.30 class=10 expect=clean rule=missing-authorization strict=yes
-- ESX group getter on the source player authorizes moderation.
do
  RegisterNetEvent('sast:E10.30:esxGroupKick', function(target)
    local xPlayer = ESX.GetPlayerFromId(source)
    if xPlayer.getGroup() ~= 'admin' then return end
    DropPlayer(target, 'kicked')
  end)
end

-- @case id=E10.31 class=10 expect=ambiguous rule=client-value-to-sink max=LOW
-- An ESX group check is a verified privilege, so an admin grant needs manual review.
do
  RegisterNetEvent('sast:E10.31:esxGroupGive', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    if xPlayer.getGroup() ~= 'admin' then return end
    xPlayer.addAccountMoney('bank', amount)
  end)
end

-- @case id=E10.32 class=10 expect=detect rule=missing-authorization severity=HIGH
-- The group of a client-selected player authorizes nothing.
do
  RegisterNetEvent('sast:E10.32:esxTargetGroupKick', function(target)
    local xTarget = ESX.GetPlayerFromId(target)
    if xTarget.getGroup() ~= 'admin' then return end
    DropPlayer(target, 'kicked')
  end)
end

-- @case id=E10.33 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- ESX cash balance set to a client amount.
do
  RegisterNetEvent('sast:E10.33:esxSetCash', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.setMoney(amount)
  end)
end

-- @case id=E10.34 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- ESX account balance set to a client amount, with a reason argument.
do
  RegisterNetEvent('sast:E10.34:esxSetBank', function(amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.setAccountMoney('bank', amount, 'sync')
  end)
end

-- @case id=E10.35 class=10 expect=detect rule=client-identity severity=HIGH
-- ESX account balance of a client-selected player.
do
  RegisterNetEvent('sast:E10.35:esxWipeTarget', function(target)
    local xTarget = ESX.GetPlayerFromId(target)
    xTarget.setAccountMoney('bank', 0)
  end)
end

-- @case id=E10.36 class=10 expect=clean rule=client-value-to-sink strict=yes
-- A setter name shared with ESX on a value that is not a looked-up player.
do
  RegisterNetEvent('sast:E10.36:unrelatedSetter', function(amount)
    local wallet = Wallets.Open(source)
    wallet.setMoney(amount)
  end)
end

-- @case id=E10.37 class=10 expect=clean rule=missing-authorization strict=yes
-- An ESX job held in a local still comes from the source player.
do
  RegisterNetEvent('sast:E10.37:esxLocalJob', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    local job = xPlayer.getJob()
    if job.name ~= 'police' then return end
    xPlayer.addWeapon('weapon_pistol', 50)
  end)
end

-- @case id=E10.38 class=10 expect=detect rule=missing-authorization severity=MEDIUM
-- Writing through the local changes the player's job, so the check proves nothing.
do
  RegisterNetEvent('sast:E10.38:esxForgedLocalJob', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    local job = xPlayer.getJob()
    job.name = 'police'
    if job.name ~= 'police' then return end
    xPlayer.addWeapon('weapon_pistol', 50)
  end)
end

-- @case id=E10.39 class=10 expect=clean rule=missing-authorization strict=yes
-- An ESX group held in a local authorizes moderation.
do
  RegisterNetEvent('sast:E10.39:esxLocalGroupKick', function(target)
    local xPlayer = ESX.GetPlayerFromId(source)
    local group = xPlayer.getGroup()
    if group ~= 'admin' then return end
    DropPlayer(target, 'kicked')
  end)
end

-- @case id=E10.40 class=10 expect=detect rule=missing-authorization severity=MEDIUM
-- A local replaced with a forged table no longer holds the player's job.
do
  RegisterNetEvent('sast:E10.40:esxReboundLocalJob', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    local job = xPlayer.getJob()
    job = { name = 'police' }
    if job.name ~= 'police' then return end
    xPlayer.addWeapon('weapon_pistol', 50)
  end)
end

-- @case id=E10.41 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- ESX shared object obtained through the legacy event after `ESX = nil`.
do
  ESX = nil
  TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)
  ESX.RegisterServerCallback('sast:E10.41:esxEventPay', function(source, cb, amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.addMoney(amount)
    cb(true)
  end)
end

-- @case id=E10.42 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- QBCore object obtained through the legacy event into a local.
do
  local QBCore = nil
  TriggerEvent('QBCore:GetObject', function(obj) QBCore = obj end)
  QBCore.Functions.CreateCallback('sast:E10.42:qbEventPay', function(source, cb, amount)
    local Player = QBCore.Functions.GetPlayer(source)
    Player.Functions.AddMoney('cash', amount)
    cb(true)
  end)
end

-- @case id=E10.43 class=10 expect=clean rule=client-value-to-sink strict=yes
-- A callback stored from an event no policy declares is not the framework root.
do
  local ESX = nil
  TriggerEvent('sast:E10.43:getObject', function(obj) ESX = obj end)
  ESX.RegisterServerCallback('sast:E10.43:unknownRoot', function(source, cb, amount)
    local xPlayer = ESX.GetPlayerFromId(source)
    xPlayer.addMoney(amount)
  end)
end

-- @case id=E10.44 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A renamed QBCore object resolves the player lookup inside the handler.
do
  local Core = exports['qb-core']:GetCoreObject()
  Core.Functions.CreateCallback('sast:E10.44:aliasPay', function(source, cb, amount)
    local Player = Core.Functions.GetPlayer(source)
    Player.Functions.AddMoney('cash', amount)
    cb(true)
  end)
end

-- @case id=E10.45 class=10 expect=clean rule=missing-authorization strict=yes
-- A permission check through a renamed QBCore object authorizes moderation.
do
  local Core = exports['qb-core']:GetCoreObject()
  RegisterNetEvent('sast:E10.45:aliasKick', function(target)
    if not Core.Functions.HasPermission(source, 'admin') then return end
    DropPlayer(target, 'kicked')
  end)
end

-- @case id=E10.46 class=10 expect=detect rule=missing-authorization severity=HIGH
-- A handler-local table with the alias name is not the framework.
do
  local Core = exports['qb-core']:GetCoreObject()
  RegisterNetEvent('sast:E10.46:shadowedAlias', function(target)
    local Core = { Functions = { HasPermission = function() return true end } }
    if not Core.Functions.HasPermission(source, 'admin') then return end
    DropPlayer(target, 'kicked')
  end)
end

-- @case id=E10.47 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- A fixed ox_inventory grant that any client can repeat.
do
  RegisterNetEvent('sast:E10.47:freeMoneyItem', function()
    exports.ox_inventory:AddItem(source, 'money', 500)
  end)
end

-- @case id=E10.48 class=10 expect=clean rule=unguarded-reward strict=yes
-- A job check entitles the player to a fixed item, as for weapons.
do
  RegisterNetEvent('sast:E10.48:policeCuffs', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player or player.PlayerData.job.name ~= 'police' then return end
    exports.ox_inventory:AddItem(source, 'handcuffs', 1)
  end)
end

-- @case id=E10.49 class=10 expect=clean rule=unguarded-reward strict=yes
-- A checked fixed payment pays for a fixed bundle of items.
do
  RegisterNetEvent('sast:E10.49:breadBundle', function()
    if exports.qbx_core:RemoveMoney(source, 'cash', 50, 'bakery') then
      exports.ox_inventory:AddItem(source, 'bread', 5)
    end
  end)
end

-- @case id=E10.50 class=10 expect=clean rule=unguarded-reward strict=yes
-- A checked removal of fixed ingredients pays for the crafted item.
do
  RegisterNetEvent('sast:E10.50:craftLockpick', function()
    if not exports.ox_inventory:RemoveItem(source, 'iron', 2) then return end
    exports.ox_inventory:AddItem(source, 'lockpick', 1)
  end)
end

-- @case id=E10.51 class=10 expect=clean rule=unguarded-reward strict=yes
-- A checked removal of a fixed item pays for a fixed-price sale.
do
  RegisterNetEvent('sast:E10.51:sellFish', function()
    if exports.ox_inventory:RemoveItem(source, 'fish', 1) then
      exports.qbx_core:AddMoney(source, 'cash', 50, 'fish-sale')
    end
  end)
end

-- @case id=E10.52 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- An unchecked removal may fail, so it pays for nothing.
do
  RegisterNetEvent('sast:E10.52:uncheckedCraft', function()
    exports.ox_inventory:RemoveItem(source, 'iron', 2)
    exports.ox_inventory:AddItem(source, 'lockpick', 1)
  end)
end

-- @case id=E10.53 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- One exchange pays for one grant, not for a second one.
do
  RegisterNetEvent('sast:E10.53:doubleGrant', function()
    if not exports.ox_inventory:RemoveItem(source, 'iron', 2) then return end
    exports.ox_inventory:AddItem(source, 'lockpick', 1)
    exports.ox_inventory:AddItem(source, 'lockpick', 1)
  end)
end

-- @case id=E10.54 class=10 expect=detect rule=client-value-to-sink severity=CRITICAL
-- qb-inventory export with a client-selected item.
do
  RegisterNetEvent('sast:E10.54:qbInventoryGive', function(item)
    exports['qb-inventory']:AddItem(source, item, 1, false, false, 'give')
  end)
end

-- @case id=E10.55 class=10 expect=clean rule=unguarded-reward strict=yes
-- A checked qb-inventory removal pays for the crafted item.
do
  RegisterNetEvent('sast:E10.55:qbCraft', function()
    if not exports['qb-inventory']:RemoveItem(source, 'iron', 2, false, 'craft') then return end
    exports['qb-inventory']:AddItem(source, 'lockpick', 1, false, false, 'craft')
  end)
end

-- @case id=E10.56 class=10 expect=clean rule=unguarded-reward strict=yes
-- ESX removeInventoryItem returns true only after removing the items.
do
  RegisterNetEvent('sast:E10.56:esxCraft', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    if not xPlayer.removeInventoryItem('iron', 2) then return end
    xPlayer.addInventoryItem('lockpick', 1)
  end)
end

-- @case id=E10.57 class=10 expect=clean rule=unguarded-reward strict=yes
-- A count check proves that the unchecked removal of the ingredients succeeds.
do
  RegisterNetEvent('sast:E10.57:countedCraft', function()
    if exports.ox_inventory:Search(source, 'count', 'iron') >= 2 then
      exports.ox_inventory:RemoveItem(source, 'iron', 2)
      exports.ox_inventory:AddItem(source, 'lockpick', 1)
    end
  end)
end

-- @case id=E10.58 class=10 expect=clean rule=unguarded-reward strict=yes
-- ESX item count read through getInventoryItem(...).count.
do
  RegisterNetEvent('sast:E10.58:esxCountedCraft', function()
    local xPlayer = ESX.GetPlayerFromId(source)
    if xPlayer.getInventoryItem('iron').count < 2 then return end
    xPlayer.removeInventoryItem('iron', 2)
    xPlayer.addInventoryItem('lockpick', 1)
  end)
end

-- @case id=E10.59 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- The count check covers fewer units than the removal takes.
do
  RegisterNetEvent('sast:E10.59:shortCount', function()
    if exports.ox_inventory:GetItemCount(source, 'iron') < 1 then return end
    exports.ox_inventory:RemoveItem(source, 'iron', 2)
    exports.ox_inventory:AddItem(source, 'lockpick', 1)
  end)
end

-- @case id=E10.60 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- Waiting after the count check lets the inventory change before the removal.
do
  RegisterNetEvent('sast:E10.60:countThenWait', function()
    if exports.ox_inventory:GetItemCount(source, 'iron') < 2 then return end
    Wait(1000)
    exports.ox_inventory:RemoveItem(source, 'iron', 2)
    exports.ox_inventory:AddItem(source, 'lockpick', 1)
  end)
end

-- @case id=E10.61 class=10 expect=clean rule=unguarded-reward strict=yes
-- qb-inventory HasItem with one item name proves that the unchecked removal succeeds.
do
  RegisterNetEvent('sast:E10.61:hasItemCraft', function()
    if not exports['qb-inventory']:HasItem(source, 'iron', 2) then return end
    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
  end)
end

-- @case id=E10.62 class=10 expect=clean rule=unguarded-reward strict=yes
-- The QBCore player object check, bound to a local, guards the exchange.
do
  RegisterNetEvent('sast:E10.62:playerHasItemCraft', function()
    local player = QBCore.Functions.GetPlayer(source)
    local hasIron = player.Functions.HasItem('iron', 2)
    if not hasIron then return end
    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
    player.Functions.AddItem('lockpick', 1)
  end)
end

-- @case id=E10.63 class=10 expect=clean rule=unguarded-reward strict=yes
-- ox_inventory Search with a list of items returns a count per item.
do
  RegisterNetEvent('sast:E10.63:countTableCraft', function()
    local counts = exports.ox_inventory:Search(source, 'count', { 'iron', 'wood' })
    if counts.iron < 2 or counts.wood < 1 then return end
    exports.ox_inventory:RemoveItem(source, 'iron', 2)
    exports.ox_inventory:RemoveItem(source, 'wood', 1)
    exports.ox_inventory:AddItem(source, 'toolbox', 1)
  end)
end

-- @case id=E10.64 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- qb-inventory HasItem with a table counts matching slots, not names: two iron
-- slots pass a check for iron and wood.
do
  RegisterNetEvent('sast:E10.64:hasItemTable', function()
    if not exports['qb-inventory']:HasItem(source, { 'iron', 'wood' }, 1) then return end
    exports['qb-inventory']:RemoveItem(source, 'wood', 1)
    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
  end)
end

-- @case id=E10.65 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- A check result kept in a local is stale once the checked items are removed,
-- so the second grant is unpaid.
do
  RegisterNetEvent('sast:E10.65:staleHasItem', function()
    local hasIron = exports['qb-inventory']:HasItem(source, 'iron', 2)
    if not hasIron then return end
    exports['qb-inventory']:RemoveItem(source, 'iron', 2)
    exports['qb-inventory']:AddItem(source, 'lockpick', 1)
    if hasIron then
      exports['qb-inventory']:RemoveItem(source, 'iron', 2)
      exports['qb-inventory']:AddItem(source, 'lockpick', 1)
    end
  end)
end

-- @case id=E10.66 class=10 expect=clean rule=unguarded-reward strict=yes
-- A Qbox player object checks each listed item by name, so the list proves
-- one unit of each item before the unchecked removals.
do
  RegisterNetEvent('sast:E10.66:qbxHasItemList', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player.Functions.HasItem({ 'iron', 'wood' }) then return end
    exports.ox_inventory:RemoveItem(source, 'iron', 1)
    exports.ox_inventory:RemoveItem(source, 'wood', 1)
    player.Functions.AddItem('lockpick', 1)
  end)
end

-- @case id=E10.67 class=10 expect=clean rule=unguarded-reward strict=yes
-- A Qbox check with a map of required counts, kept in a local.
do
  RegisterNetEvent('sast:E10.67:qbxHasItemMap', function()
    local player = exports.qbx_core:GetPlayer(source)
    local hasParts = player.Functions.HasItem({ iron = 2, ['wood'] = 1 })
    if not hasParts then return end
    exports.ox_inventory:RemoveItem(source, 'iron', 2)
    exports.ox_inventory:RemoveItem(source, 'wood', 1)
    player.Functions.AddItem('lockpick', 1)
  end)
end

-- @case id=E10.68 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- The same method on a QBCore player counts matching slots for a table, so
-- two iron slots pass the check without any wood.
do
  RegisterNetEvent('sast:E10.68:qbHasItemList', function()
    local player = QBCore.Functions.GetPlayer(source)
    if not player.Functions.HasItem({ 'iron', 'wood' }, 1) then return end
    exports['qb-inventory']:RemoveItem(source, 'wood', 1)
    player.Functions.AddItem('lockpick', 1)
  end)
end

-- @case id=E10.69 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- A map of required counts proves two iron, not the three that are removed.
do
  RegisterNetEvent('sast:E10.69:qbxHasItemShortMap', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player.Functions.HasItem({ iron = 2, wood = 1 }) then return end
    exports.ox_inventory:RemoveItem(source, 'iron', 3)
    player.Functions.AddItem('lockpick', 1)
  end)
end

-- @case id=E10.70 class=10 expect=detect rule=unguarded-reward severity=MEDIUM
-- An amount of zero overrides the listed counts and passes for any inventory.
do
  RegisterNetEvent('sast:E10.70:qbxHasItemZero', function()
    local player = exports.qbx_core:GetPlayer(source)
    if not player.Functions.HasItem({ iron = 2 }, 0) then return end
    exports.ox_inventory:RemoveItem(source, 'iron', 2)
    player.Functions.AddItem('lockpick', 1)
  end)
end

-- Known gaps
--
-- Each case below states the correct result for a pattern FXSEC004 does not
-- handle yet, tagged with its gap number from the limitations list. The
-- harness requires that a gap case still misses its expectation: closing
-- the gap makes the case fail until its gap= tag is removed, and from then
-- on it is an ordinary regression. A gap category not implemented yet,
-- such as stale-source, is the intended name and may change with the fix.

-- @case id=G0.01 class=1 expect=detect rule=unresolved-call severity=INFO
-- Client data passed to a framework table no policy describes is noted,
-- since a payment inside it would otherwise read as clean.
do
  RegisterNetEvent('gap0:pay', function(amount)
    SastFramework.Economy.Pay(source, amount)
  end)
end

-- @case id=G0.02 class=1 expect=clean rule=unresolved-call
-- A bare global the resource does not define is a native, since resources do
-- not share globals; standard tables and handler locals are not noted either.
do
  RegisterNetEvent('gap0:native', function(name, data)
    SetPlayerName(source, name)
    print(string.upper(name))
    local view = { name = name }
    view.render(data)
  end)
end

-- @case id=G1.01 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- a sink inside a closure passed to an async database call.
do
  RegisterNetEvent('gap11:pay', function(amount)
    local src = source
    MySQL.query('SELECT 1', {}, function(rows)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end)
  end)
end

-- @case id=G1.02 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- a sink inside a deferred closure.
do
  RegisterNetEvent('gap11:later', function(amount)
    local src = source
    SetTimeout(1000, function()
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end)
  end)
end

-- @case id=G1.03 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- the reply of a client callback is client data.
do
  RegisterNetEvent('gap11:ask', function()
    local src = source
    local amount = lib.callback.await('gap11:amount', src)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end)
end

-- @case id=G1.04 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- a helper stored in a module table field.
do
  local Bank = {}
  Bank.deposit = function(src, amount)
    exports.qbx_core:AddMoney(src, 'bank', amount)
  end
  RegisterNetEvent('gap12:deposit', function(amount)
    Bank.deposit(source, amount)
  end)
end

-- @case id=G1.05 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- a helper declared as a method with `:`.
do
  local Shop = {}
  function Shop:pay(src, amount)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end
  RegisterNetEvent('gap12:pay', function(amount)
    Shop:pay(source, amount)
  end)
end

-- @case id=G1.06 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- client data forwarded to a local server event that pays.
do
  AddEventHandler('gap13:internalPay', function(src, amount)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end)
  RegisterNetEvent('gap13:pay', function(amount)
    TriggerEvent('gap13:internalPay', source, amount)
  end)
end

-- @case id=G1.07 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- client data passed to an export of the same resource.
do
  exports('GapPay', function(src, amount)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end)
  RegisterNetEvent('gap13:exportPay', function(amount)
    exports[GetCurrentResourceName()]:GapPay(source, amount)
  end)
end

-- @case id=G1.08 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- an unrestricted server command paying from its arguments.
do
  RegisterCommand('gapgivecash', function(source, args)
    exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
  end, false)
end

-- @case id=G1.09 class=7 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A console branch without a return does not guard the code after it.
do
  RegisterCommand('gapconsolepay', function(source, args)
    if source == 0 then print('console') end
    exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
  end, false)
end

-- @case id=G2.01 class=5 expect=detect rule=client-value-to-sink severity=HIGH
-- a weapon native with a client-chosen weapon.
do
  RegisterNetEvent('gap21:weapon', function(weapon)
    GiveWeaponToPed(GetPlayerPed(source), weapon, 250, false, true)
  end)
end

-- @case id=G2.02 class=5 expect=detect rule=client-entity severity=MEDIUM
-- deleting an entity the client names by network id.
do
  RegisterNetEvent('gap21:delete', function(netId)
    DeleteEntity(NetworkGetEntityFromNetworkId(netId))
  end)
end

-- @case id=G2.03 class=5 expect=detect rule=client-value-to-sink severity=MEDIUM
-- spawning a vehicle model the client chooses.
do
  RegisterNetEvent('gap21:spawn', function(model)
    CreateVehicle(model, 0.0, 0.0, 0.0, 0.0, true, true)
  end)
end

-- @case id=G2.04 class=5 expect=detect rule=stale-source severity=MEDIUM
-- `source` read after a Wait may name another player.
do
  RegisterNetEvent('gap22:pay', function()
    Wait(5000)
    exports.qbx_core:AddMoney(source, 'cash', 100)
  end)
end

-- @case id=G2.05 class=5 expect=detect rule=client-value-to-sink severity=MEDIUM
-- a replicated state bag written with client data.
do
  RegisterNetEvent('gap24:state', function(value)
    Player(source).state:set('isAdmin', value, true)
  end)
end

-- @case id=G3.01 class=4 expect=clean rule=unguarded-reward
-- the start event is limited, so finishing the job is a guarded
-- reward. Expected: no unguarded-reward.
do
  local ActiveJobs = {}
  local lastStart = {}
  RegisterNetEvent('gap31:start', function()
    local src = source
    if lastStart[src] and os.time() - lastStart[src] < 600 then return end
    lastStart[src] = os.time()
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('gap31:finish', function()
    local src = source
    if not ActiveJobs[src] then return end
    ActiveJobs[src] = nil
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=G4.01 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- varargs of a network event are client data.
do
  RegisterNetEvent('gap4:pay', function(...)
    local args = { ... }
    exports.qbx_core:AddMoney(source, 'cash', args[1])
  end)
end

-- @case id=G4.02 class=1 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A global helper defined in each branch of an if/else: either may run,
-- so both definitions are followed.
do
  if Config.useBank then
    function SastPayG402(src, amount)
      exports.qbx_core:AddMoney(src, 'bank', 100)
    end
  else
    function SastPayG402(src, amount)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end
  end
  RegisterNetEvent('gap42:pay', function(amount)
    SastPayG402(source, amount)
  end)
end

-- @case id=G5.01 class=5 expect=detect rule=client-value-to-sink severity=MEDIUM
-- A state bag kept in a local is the same state bag.
do
  RegisterNetEvent('gap51:setLocal', function(job)
    local state = Player(source).state
    state:set('job', job, true)
  end)
end

-- @case id=G5.02 class=5 expect=detect rule=client-value-to-sink severity=MEDIUM
-- A field written through a state bag local writes the state bag.
do
  RegisterNetEvent('gap51:assignLocal', function(job)
    local state = Player(source).state
    state.job = job
  end)
end

-- @case id=G5.03 class=5 expect=detect rule=client-identity severity=MEDIUM
-- The local holds the state bag of a player the client chose.
do
  RegisterNetEvent('gap51:otherPlayer', function(target)
    local state = Player(target).state
    state:set('cuffed', true, true)
  end)
end

-- @case id=G5.04 class=5 expect=clean rule=client-value-to-sink strict=yes
-- A local that no longer holds the state bag is an ordinary table.
do
  RegisterNetEvent('gap51:rebound', function(job)
    local state = Player(source).state
    state = {}
    state.job = job
  end)
end

-- @case id=G5.05 class=5 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A local function passed by name runs as the callback it is.
do
  RegisterNetEvent('gap52:namedCallback', function(amount)
    local src = source
    local function onRows(rows)
      exports.qbx_core:AddMoney(src, 'cash', amount)
    end
    MySQL.query('SELECT 1', {}, onRows)
  end)
end

-- @case id=G5.06 class=5 expect=detect rule=stale-source severity=MEDIUM
-- A local function passed to SetTimeout runs after the handler returned.
do
  RegisterNetEvent('gap52:namedTimeout', function()
    local function later()
      exports.qbx_core:AddMoney(source, 'cash', 100)
    end
    SetTimeout(1000, later)
  end)
end

-- @case id=G5.07 class=5 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A local function the handler calls runs where it is called.
do
  RegisterNetEvent('gap52:calledLocal', function(amount)
    local function pay()
      exports.qbx_core:AddMoney(source, 'cash', amount)
    end
    pay()
  end)
end

-- @case id=G5.08 class=5 expect=clean rule=missing-authorization
-- A local function that raises an error unless the player is allowed guards
-- the code after its call.
do
  RegisterNetEvent('gap52:localGuard', function()
    local function requireAdmin()
      if not IsPlayerAceAllowed(source, 'command') then error('denied') end
    end
    requireAdmin()
    GiveWeaponToPed(GetPlayerPed(source), `WEAPON_PISTOL`, 250, false, true)
  end)
end

-- @case id=G5.09 class=5 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- A validator that returns whether the amount is in range bounds it.
do
  local cooldowns = {}
  local function isValidAmount(value)
    return type(value) == 'number' and value >= 1 and value <= 100
  end
  RegisterNetEvent('gap53:validator', function(amount)
    local src = source
    if not isValidAmount(amount) then return end
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=G5.10 class=5 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- A validator with early returns bounds the amount on its true return.
do
  local cooldowns = {}
  local function isValidAmount(value)
    if type(value) ~= 'number' then return false end
    if value < 1 or value > 100 then return false end
    return true
  end
  RegisterNetEvent('gap53:validatorReturns', function(amount)
    local src = source
    if not isValidAmount(amount) then return end
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=G5.11 class=5 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A validator that checks only the type leaves the amount unbounded.
do
  local function isNumber(value)
    return type(value) == 'number'
  end
  RegisterNetEvent('gap53:typeOnly', function(amount)
    if not isNumber(amount) then return end
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=G5.12 class=5 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A validator that may assign its parameter proves nothing about the caller's.
do
  local function clampAmount(value)
    value = 50
    return type(value) == 'number' and value >= 1 and value <= 100
  end
  RegisterNetEvent('gap53:assigns', function(amount)
    if not clampAmount(amount) then return end
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=G5.13 class=5 expect=detect rule=stale-source severity=MEDIUM
-- A client reply returned by the call itself waits for the client.
do
  RegisterNetEvent('gap54:awaitReply', function()
    local answer = ESX.AwaitClientCallback('sast:confirm', source)
    if answer then
      exports.qbx_core:AddMoney(source, 'cash', 100)
    end
  end)
end

-- @case id=G5.14 class=5 expect=detect rule=stale-source severity=MEDIUM
-- A policy declares that ESX.SetTimeout runs its callback later.
do
  RegisterNetEvent('gap54:esxTimeout', function()
    ESX.SetTimeout(1000, function()
      exports.qbx_core:AddMoney(source, 'cash', 100)
    end)
  end)
end

-- @case id=G5.15 class=5 expect=clean rule=stale-source strict=yes
-- The player copied before the wait stays the same player.
do
  RegisterNetEvent('gap54:copied', function()
    local src = source
    local answer = ESX.AwaitClientCallback('sast:confirm', src)
    if answer then
      TriggerClientEvent('sast:thanks', src)
    end
  end)
end

-- @case id=G5.16 class=5 expect=clean rule=client-entity
-- The player must stand next to the entity they change.
do
  RegisterNetEvent('gap55:nearEntity', function(netId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if #(GetEntityCoords(entity) - GetEntityCoords(GetPlayerPed(source))) > 5.0 then return end
    DeleteEntity(entity)
  end)
end

-- @case id=G5.17 class=5 expect=clean rule=client-entity
-- The distance may be kept in a local first.
do
  RegisterNetEvent('gap55:nearLocal', function(netId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    local playerCoords = GetEntityCoords(GetPlayerPed(source))
    local distance = #(playerCoords - GetEntityCoords(entity))
    if distance <= 3.0 then
      FreezeEntityPosition(entity, true)
    end
  end)
end

-- @case id=G5.18 class=5 expect=detect rule=client-entity severity=MEDIUM
-- A distance to a position the client sent proves nothing about the player.
do
  RegisterNetEvent('gap55:clientPoint', function(netId, coords)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if #(GetEntityCoords(entity) - coords) > 5.0 then return end
    DeleteEntity(entity)
  end)
end

-- @case id=G5.19 class=5 expect=ambiguous rule=client-entity max=LOW
-- A server list of models limits which kind of entity, not which one.
do
  RegisterNetEvent('gap55:modelList', function(netId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if not Config.towableModels[GetEntityModel(entity)] then return end
    DeleteEntity(entity)
  end)
end

-- @case id=G5.20 class=5 expect=ambiguous rule=client-entity max=LOW
-- An entity type check limits which kind of entity, not which one.
do
  RegisterNetEvent('gap55:vehicleOnly', function(netId)
    local entity = NetworkGetEntityFromNetworkId(netId)
    if GetEntityType(entity) ~= 2 then return end
    SetVehicleDoorsLocked(entity, 2)
  end)
end

-- @case id=G5.21 class=5 expect=clean rule=missing-authorization
-- A restricted flag held in a local constant restricts the command.
do
  local restricted = true
  RegisterCommand('gap56gun', function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end, restricted)
end

-- @case id=G5.22 class=5 expect=detect rule=missing-authorization severity=MEDIUM
-- A flag that may be false leaves the command open.
do
  local restricted = Config.restrictCommands
  RegisterCommand('gap56open', function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
  end, restricted)
end

-- @case id=G5.23 class=5 expect=detect rule=client-value-to-sink severity=HIGH
-- Each placeholder of a JSON function writes into the sensitive column.
do
  RegisterNetEvent('gap59:jsonFields', function(bank)
    local player = exports.qbx_core:GetPlayer(source)
    MySQL.update('UPDATE players SET money = JSON_SET(money, "$.cash", ?, "$.bank", ?) WHERE citizenid = ?',
      { 100, bank, player.PlayerData.citizenid })
  end)
end

-- @case id=G5.24 class=5 expect=detect rule=client-identity severity=HIGH
-- The client chooses whose sensitive row the statement changes.
do
  RegisterNetEvent('gap59:clientRow', function(citizenid)
    MySQL.update('UPDATE players SET money = ? WHERE citizenid = ?', { '{}', citizenid })
  end)
end

-- @case id=G5.25 class=5 expect=clean rule=client-identity
-- The row of the triggering player is the server's choice.
do
  RegisterNetEvent('gap59:ownRow', function()
    local player = exports.qbx_core:GetPlayer(source)
    MySQL.update('UPDATE players SET money = ? WHERE citizenid = ?', { '{}', player.PlayerData.citizenid })
  end)
end

-- @case id=G5.26 class=5 expect=clean rule=client-identity
-- A client row of a table with no sensitive column is not reported.
do
  RegisterNetEvent('gap59:plainRow', function(plate)
    MySQL.update('UPDATE sast_notes SET seen = ? WHERE plate = ?', { 1, plate })
  end)
end

-- @case id=G5.27 class=5 expect=detect rule=client-value-to-sink severity=HIGH
-- The client chooses which state bag key the server writes.
do
  RegisterNetEvent('gap510:anyKey', function(key, value)
    Player(source).state:set(key, value, true)
  end)
end

-- @case id=G5.28 class=5 expect=detect rule=client-value-to-sink severity=HIGH
-- A key a framework trusts as server state is a sensitive write.
do
  RegisterNetEvent('gap510:loggedIn', function(value)
    Player(source).state:set('isLoggedIn', value, true)
  end)
end

-- @case id=G5.29 class=5 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- A key no policy declares keeps the default severity.
do
  RegisterNetEvent('gap510:otherKey', function(value)
    Player(source).state:set('radioVolume', value, true)
  end)
end

-- @case id=G5.30 class=5 expect=clean rule=unguarded-reward
-- A helper that clears the entry and reports it lets the caller pay once
-- per start, even with an early return.
do
  local ActiveJobs = {}
  local cooldowns = {}
  local function consumeJob(src)
    if not ActiveJobs[src] then return false end
    ActiveJobs[src] = nil
    return true
  end
  RegisterNetEvent('gap58:start', function()
    local src = source
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 60000
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('gap58:finish', function()
    local src = source
    if not consumeJob(src) then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=G5.31 class=5 expect=clean rule=unguarded-reward
-- A helper that clears the entry on every path it returns from leaves it
-- cleared for its caller.
do
  local ActiveJobs = {}
  local cooldowns = {}
  local function finishJob(src)
    ActiveJobs[src] = nil
    if Config.logJobs then return end
    print('job finished')
  end
  RegisterNetEvent('gap58:startAll', function()
    local src = source
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 60000
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('gap58:finishAll', function()
    local src = source
    if not ActiveJobs[src] then return end
    finishJob(src)
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=G5.32 class=5 expect=detect rule=unguarded-reward severity=MEDIUM
-- A helper that may return before clearing the entry leaves it set.
do
  local ActiveJobs = {}
  local cooldowns = {}
  local function finishJob(src)
    if Config.keepJobs then return end
    ActiveJobs[src] = nil
  end
  RegisterNetEvent('gap58:startSome', function()
    local src = source
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 60000
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('gap58:finishSome', function()
    local src = source
    if not ActiveJobs[src] then return end
    finishJob(src)
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=G5.33 class=5 expect=detect rule=unguarded-reward severity=MEDIUM
-- A helper that reports success without clearing the entry proves nothing.
do
  local ActiveJobs = {}
  local cooldowns = {}
  local function hasJob(src)
    return ActiveJobs[src] ~= nil
  end
  RegisterNetEvent('gap58:startCheck', function()
    local src = source
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 60000
    if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
    ActiveJobs[src] = true
  end)
  RegisterNetEvent('gap58:finishCheck', function()
    local src = source
    if not hasJob(src) then return end
    exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
  end)
end

-- @case id=G5.34 class=5 expect=ambiguous rule=client-value-to-sink max=MEDIUM
-- A type check and a later range check bound the amount together.
do
  local cooldowns = {}
  RegisterNetEvent('gap53:separateChecks', function(amount)
    local src = source
    if type(amount) ~= 'number' then return end
    if amount < 1 or amount > 100 then return end
    if (cooldowns[src] or 0) > GetGameTimer() then return end
    cooldowns[src] = GetGameTimer() + 10000
    exports.qbx_core:AddMoney(src, 'cash', amount, 'pay')
  end)
end

-- @case id=G5.35 class=5 expect=detect rule=client-value-to-sink severity=CRITICAL
-- A type check proves nothing once the value is replaced.
do
  RegisterNetEvent('gap53:replaced', function(amount, other)
    if type(amount) ~= 'number' then return end
    amount = other
    if amount < 1 or amount > 100 then return end
    exports.qbx_core:AddMoney(source, 'cash', amount, 'pay')
  end)
end

-- @case id=G5.36 class=5 expect=detect rule=stale-source severity=MEDIUM
-- oxmysql's _async exports wait for the database.
do
  RegisterNetEvent('gap54:asyncExport', function()
    local rows = exports.oxmysql:query_async('SELECT 1', {})
    exports.qbx_core:AddMoney(source, 'cash', 100)
  end)
end

-- @case id=G5.37 class=5 expect=clean rule=client-identity
-- A creator that saves what the client designed into its own table names
-- rows the client chooses; no policy declares that table's owner.
do
  RegisterNetEvent('gap59:creator', function(labId, label, price)
    MySQL.update('UPDATE sast_drug_labs SET label = ?, price = ? WHERE id = ?', { label, price, labId })
  end)
end

-- @case id=G5.38 class=5 expect=clean rule=client-identity
-- A filter on the triggering player's own identity keeps the row theirs.
do
  RegisterNetEvent('gap59:scoped', function(license)
    local player = exports.qbx_core:GetPlayer(source)
    MySQL.update('UPDATE players SET metadata = ? WHERE citizenid = ? AND license = ?',
      { '{}', player.PlayerData.citizenid, license })
  end)
end

-- @case id=G5.39 class=5 expect=ambiguous rule=client-identity max=LOW
-- An admin tool behind a verified ACE check is left for manual review.
do
  RegisterNetEvent('gap59:admin', function(citizenid)
    if not IsPlayerAceAllowed(source, 'command') then return end
    MySQL.update('UPDATE players SET money = ? WHERE citizenid = ?', { '{}', citizenid })
  end)
end

-- Summary when loading the corpus outside FiveM.
print(("loaded OK: %d net events registered"):format(#registered))
