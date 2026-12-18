# Roadmap

This file tracks known gaps and planned work. FXSEC004 is a bounded analysis; the items below describe code that it does not model yet. Each change should add positive and negative regression cases, as described in [CONTRIBUTING](.github/CONTRIBUTING.md).

## Known gaps

### Framework coverage

- **SQL transactions.** Statements of `MySQL.transaction` are read only from a table constructor in the call; a table of statements built elsewhere is reported only when the client supplies it.

### Analysis model

- Event names built at runtime are not evaluated: a handler registered inline under such a name is analyzed, and `AddEventHandler` links to `RegisterNetEvent` only when both spell the name with the same expression. Handlers kept in a table constructor with static keys and registered in a `pairs` loop are analyzed; a table written after its construction, and other indirect calls or handlers selected at runtime, are not resolved.
- Helper calls, and the values they return, are followed up to a fixed depth: same-file local functions, global functions any server file declares at file level, and functions stored at file level in a module table created with a constructor (`T.f`, `T:f`, or a constructor field), from a local table in its own file or a global table in any server file. A global function declared in a branch at file level is followed together with every other definition the name may hold, as the arms of an `if`/`else` or a definition replaced in a configuration branch, and the outcomes are joined; a name that may still hold something else, such as a native, is also checked as that name, and a call with more than one possible definition proves no guard by its result. A global or module function declared in a loop or function is not followed, nor is a module function declared in a branch, nor is a module table written with a computed key, a deeper path such as `T.a.f`, or a method called with `.` or a field function called with `:`. A helper used as a condition proves an authorization, ACE or distance guard when every return of a possibly truthy value proves it; a cooldown checked inside a helper of another file is recognized only for a table that is global in both files.
- Functions written inside a handler and passed to a call, such as database callbacks and `SetTimeout` bodies, are analyzed where they are written, with the handler's values and guards at that point. A local function declared in the handler and passed by name is not analyzed, and code inside such a function does not affect the handler after it.
- `TriggerEvent` with a static name runs the resource's local-only handlers of that event as helpers, with `source` naming no client; handlers that are also network events are analyzed on their own. Exports of the resource declared at file level with `exports('Name', fn)` are followed when called as `exports[GetCurrentResourceName()]:Name(...)` or through the resource's own name. Events and exports of other resources are not followed.
- Server commands are analyzed from `RegisterCommand(name, handler, restricted)` with a function handler. A restricted flag other than the literal `true` leaves the command open; ACE grants in `server.cfg` are not read.
- Server natives are recognized from a fixed catalog of weapon, health and armour, entity, spawn and routing bucket natives. The only entity guard recognized is an ownership check against `source` on a local; distance to the entity, entity type checks, and per-model allow lists are not.
- A stale `source` is recognized after `Wait`, `Citizen.Wait`, `Citizen.Await`, `.await` calls and helpers that call them, and inside callbacks passed to `SetTimeout`, `CreateThread`, `PerformHttpRequest`, asynchronous SQL calls and client reply contracts. Callbacks of other calls are treated as running at once, and a yield inside an unresolved call is not seen.
- State bag writes are recognized on `Player(...).state`, `Entity(...).state` and `GlobalState` directly; a state bag kept in a local, such as `local state = Player(src).state`, is not followed. Every client value written to a state bag is reported at the same severity; which keys other scripts rely on is not modeled.
- Parameterized SQL writes are read only for static `UPDATE ... SET` and `INSERT INTO ... VALUES` text with the parameters as a table constructor in the call; JSON functions that change one field of a sensitive column, and the row a client names in the `WHERE` clause, are not modeled.
- Validation inside a helper is adopted only from a helper with no `return` statement whose checked parameter it does not assign; a validator that returns a status, as `if not isValid(amount) then return end`, is recognized only for the guards a helper predicate can prove.
- State shared across events is modeled only for an entry of a table indexed by the triggering player that one handler checks and clears and others set; state kept across resources or restarts is not modeled. A clear in a helper with an early `return` is not credited.

## Planned work

1. **Measure FXSEC004 on real resources.** Collect representative resources from each supported framework with permission to use them, record false positives and false negatives, and turn every reproducible case into a synthetic fixture.
2. **Verify framework contracts against pinned versions.** Document the framework versions each bundled profile in `policies/` assumes, and add a regression for each contract.
3. **Clarify CI guarantees.** Document how `[analysis-incomplete]` interacts with `--fail-on` and how to consume JSON and SARIF output without reading "no findings" as "no risk".
4. **Performance baselines.** Measure scan time on large resources and revisit the analysis work limits if real code triggers incomplete analysis too often.

Contributions to any item are welcome.
