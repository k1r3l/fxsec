-- Gap 0: client data passed to a call FXSEC cannot resolve is reported as
-- clean. Expected: an INFO note at the call.
RegisterNetEvent('gap0:pay', function(amount)
  SomeFrameworkPay(source, amount)
end)
