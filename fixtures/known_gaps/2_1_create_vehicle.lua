-- Gap 2.1: spawning a vehicle model the client chooses.
RegisterNetEvent('gap21:spawn', function(model)
  CreateVehicle(model, 0.0, 0.0, 0.0, 0.0, true, true)
end)
