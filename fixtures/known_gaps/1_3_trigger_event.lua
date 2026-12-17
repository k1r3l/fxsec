-- Gap 1.3: client data forwarded to a local server event that pays.
AddEventHandler('gap13:internalPay', function(src, amount)
  exports.qbx_core:AddMoney(src, 'cash', amount)
end)
RegisterNetEvent('gap13:pay', function(amount)
  TriggerEvent('gap13:internalPay', source, amount)
end)
