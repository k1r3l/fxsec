-- Gap 1.4: an unrestricted server command paying from its arguments.
RegisterCommand('gapgivecash', function(source, args)
  exports.qbx_core:AddMoney(tonumber(args[1]), 'cash', tonumber(args[2]))
end, false)
