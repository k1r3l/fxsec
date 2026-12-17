-- Gap 1.2: a helper stored in a module table field.
local Bank = {}
Bank.deposit = function(src, amount)
  exports.qbx_core:AddMoney(src, 'bank', amount)
end
RegisterNetEvent('gap12:deposit', function(amount)
  Bank.deposit(source, amount)
end)
