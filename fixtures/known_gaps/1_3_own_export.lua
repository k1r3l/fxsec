-- Gap 1.3: client data passed to an export of the same resource.
exports('GapPay', function(src, amount)
  exports.qbx_core:AddMoney(src, 'cash', amount)
end)
RegisterNetEvent('gap13:exportPay', function(amount)
  exports[GetCurrentResourceName()]:GapPay(source, amount)
end)
