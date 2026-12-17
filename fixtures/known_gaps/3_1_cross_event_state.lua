-- Gap 3.1: the start event is limited, so finishing the job is a guarded
-- reward. Expected: no unguarded-reward.
local ActiveJobs = {}
local lastStart = {}
RegisterNetEvent('gap31:start', function()
  local src = source
  if lastStart[src] and os.time() - lastStart[src] < 600 then return end
  lastStart[src] = os.time()
  if #(GetEntityCoords(GetPlayerPed(src)) - Config.jobStart) > 5 then return end
  ActiveJobs[src] = true
end)
RegisterNetEvent('gap31:finish', function()
  local src = source
  if not ActiveJobs[src] then return end
  ActiveJobs[src] = nil
  exports.qbx_core:AddMoney(src, 'cash', Config.jobReward)
end)
