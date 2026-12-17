-- Gap 1.1: a sink inside a closure passed to an async database call.
RegisterNetEvent('gap11:pay', function(amount)
  local src = source
  MySQL.query('SELECT 1', {}, function(rows)
    exports.qbx_core:AddMoney(src, 'cash', amount)
  end)
end)
