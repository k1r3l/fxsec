RegisterNetEvent('fixture:client-only', function(amount)
    exports.qbx_core:AddMoney(source, 'cash', amount)
end)
