-- Gap 2.1: deleting an entity the client names by network id.
RegisterNetEvent('gap21:delete', function(netId)
  DeleteEntity(NetworkGetEntityFromNetworkId(netId))
end)
