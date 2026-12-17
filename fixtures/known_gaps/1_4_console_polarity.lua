-- Gap 1.4: `source ~= 0` returning leaves the console path, not players,
-- so this check protects nothing for players. Expected: still reported.
RegisterCommand('gapconsolepay', function(source, args)
  if source == 0 then print('console') end
  exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
end, false)
