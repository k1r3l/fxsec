# Roadmap

This file tracks known gaps and planned work. FXSEC004 is a bounded analysis; the items below describe code that it does not model yet. Each change should add positive and negative regression cases, as described in [CONTRIBUTING](.github/CONTRIBUTING.md).

## Known gaps

### Framework coverage

- **ESX method-based accessors.** Job checks through `xPlayer.getJob().name` and group checks through `xPlayer.getGroup()` are not recognized as authorization; only the `job.name` field is. `setMoney` and `setAccountMoney` are not modeled as money sinks.
- **Event-based core object acquisition.** `TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)` and the equivalent QBCore pattern do not bind the framework root, so callbacks registered through it are not discovered.
- **Renamed core object aliases inside handlers.** `local Core = exports['qb-core']:GetCoreObject()` keeps `Core.Functions.CreateCallback` recognized as a registration, but inside the handler `Core.Functions.GetPlayer` does not match the `QBCore.Functions.GetPlayer` lookup, because flow analysis does not see file-level bindings.
- **ox_inventory rewards.** A server-fixed grant such as `exports.ox_inventory:AddItem(source, 'money', 500)` without guards does not produce an `unguarded-reward` finding; reward checks are modeled for money sinks only.
- **SQL transactions.** `MySQL.transaction` is not a SQL sink, because its argument mixes query text with parameter values. Modeling it requires reading the query fields of the transaction table separately.

### Analysis model

- Dynamic event names, indirect calls, and handlers selected at runtime are not resolved.
- Same-file helper calls are followed up to a fixed depth; helper return values are not tracked.
- State shared across events, resources, or restarts (cooldowns, business workflows) is not proved.

## Planned work

1. **Measure FXSEC004 on real resources.** Collect representative resources from each supported framework with permission to use them, record false positives and false negatives, and turn every reproducible case into a synthetic fixture.
2. **Verify framework contracts against pinned versions.** Document the framework versions each bundled profile in `policies/` assumes, and add a regression for each contract.
3. **Clarify CI guarantees.** Document how `[analysis-incomplete]` interacts with `--fail-on` and how to consume JSON and SARIF output without reading "no findings" as "no risk".
4. **Performance baselines.** Measure scan time on large resources and revisit the analysis work limits if real code triggers incomplete analysis too often.

Contributions to any item are welcome; please open an issue first to discuss the approach.
