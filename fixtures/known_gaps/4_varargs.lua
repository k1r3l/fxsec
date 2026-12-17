-- Gap 4: varargs of a network event are client data.
RegisterNetEvent('gap4:pay', function(...)
  local args = { ... }
  exports.qbx_core:AddMoney(source, 'cash', args[1])
end)
