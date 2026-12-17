-- Gap 2.4: a replicated state bag written with client data.
RegisterNetEvent('gap24:state', function(value)
  Player(source).state:set('isAdmin', value, true)
end)
