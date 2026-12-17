-- Gap 2.2: `source` read after a Wait may name another player.
RegisterNetEvent('gap22:pay', function()
  Wait(5000)
  exports.qbx_core:AddMoney(source, 'cash', 100)
end)
