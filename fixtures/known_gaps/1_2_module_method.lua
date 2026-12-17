-- Gap 1.2: a helper declared as a method with `:`.
local Shop = {}
function Shop:pay(src, amount)
  exports.qbx_core:AddMoney(src, 'cash', amount)
end
RegisterNetEvent('gap12:pay', function(amount)
  Shop:pay(source, amount)
end)
