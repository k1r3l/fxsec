RegisterNetEvent('fixture:direct', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
end)

RegisterNetEvent('fixture:split')
AddEventHandler('fixture:split', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
end)

RegisterServerEvent('fixture:legacy')
AddEventHandler('fixture:legacy', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
end)

local function namedHandler(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
end
RegisterNetEvent('fixture:named', namedHandler)

local eventName = 'fixture:' .. 'constant'
RegisterNetEvent(eventName, function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
end)

lib.callback.register('fixture:ox-callback', function(source, amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
end)

QBCore.Functions.CreateCallback('fixture:qbc-callback', function(source, cb, amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
    cb(true)
end)

RegisterNetEvent('fixture:paid-shop', function(item)
    local player = exports.qbx_core:GetPlayer(source)
    if not player then return end
    local price = Config.prices[item]
    if not price then return end
    if not player.Functions.RemoveMoney('cash', price) then return end
    exports.ox_inventory:AddItem(source, item, 1)
end)
