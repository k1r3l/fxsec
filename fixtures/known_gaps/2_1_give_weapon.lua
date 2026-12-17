-- Gap 2.1: a weapon native with a client-chosen weapon.
RegisterNetEvent('gap21:weapon', function(weapon)
  GiveWeaponToPed(GetPlayerPed(source), weapon, 250, false, true)
end)
