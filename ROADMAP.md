# Roadmap

This file tracks known gaps and planned work. FXSEC004 is a bounded analysis; the items below describe code that it does not model yet. Each change should add positive and negative regression cases, as described in [CONTRIBUTING](.github/CONTRIBUTING.md).

## Known gaps

### Framework coverage

- **Item checks of several items.** `HasItem` with a table of items is not accepted as payment, because qb-inventory counts matching slots rather than distinct names. Qbox's `Player.Functions.HasItem` checks each name correctly, but it shares the `Functions.HasItem` contract with QBCore. Supporting it would need contracts that differ per framework for the same method.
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

Contributions to any item are welcome.
