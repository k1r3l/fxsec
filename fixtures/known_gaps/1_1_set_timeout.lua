-- Gap 1.1: a sink inside a deferred closure.
RegisterNetEvent('gap11:later', function(amount)
  local src = source
  SetTimeout(1000, function()
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end)
end)
