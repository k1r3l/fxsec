-- Gap 1.1: the reply of a client callback is client data.
RegisterNetEvent('gap11:ask', function()
  local src = source
  local amount = lib.callback.await('gap11:amount', src)
  exports.qbx_core:AddMoney(src, 'cash', amount)
end)
