# FXSEC

**Static Application Security Testing (SAST) for CfxLua/FiveM resources.**

It scans Lua code used in FiveM resources and reports security issues in the source code and parses Lua into an AST and uses that representation to inspect code structure, resolve local bindings and follow selected data flows. Scanned code is never executed.

[![CI](https://github.com/k1r3l/fxsec/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/k1r3l/fxsec/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## What it checks

FXSEC currently includes four rules:

| Rule         | Description                                                                                                                      |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------- |
| **FXSEC001** | Detects dynamic code and command execution (`load`, `loadstring`, `dofile`, `os.execute`, `io.popen`), including when it is concealed: through aliases and conditional reassignments, `_G`/`_ENV` lookups, `rawget`, keys built from `string.char`, concatenation, `table.concat` or `:reverse()`, and `pcall`/`xpcall` wrappers. Severity reflects where the code comes from: HTTP responses, payloads embedded in resource files, local files or literals. || **FXSEC002** | Finds server-side Lua files that may be exposed to clients through `fxmanifest.lua` declarations.                                |
| **FXSEC003** | Detects credentials, including Discord webhooks and Fivemanage API keys, in files distributed to clients.                        |
| **FXSEC004** | Analyzes network events, callbacks, and server commands for unsafe use of client-controlled data and missing authorization checks. |

> FXSEC004 follows selected data flows from client-accessible entry points to sensitive operations. These include money and inventory functions, SQL queries, server commands, HTTP requests and file operations, it also recognizes certain server-side authorization checks, such as ACE permissions and player permission or role checks.

## Requirements

### Build

Clone the repository and build the release binary:

```bash
git clone https://github.com/k1r3l/fxsec.git
cd fxsec
cargo build --release
```

The binary is written to:

```
target/release/fxsec
```

## Usage

Scan a resource:

```bash
fxsec scan ./resources/my-resource
```

List the available rules:

```bash
fxsec rules
```

Choose an output format:

```bash
fxsec scan ./resources/my-resource --format text
fxsec scan ./resources/my-resource --format json
fxsec scan ./resources/my-resource --format sarif
```

Set the severity threshold that causes a scan to fail:

```bash
fxsec scan ./resources/my-resource --fail-on high
```

Findings include the file path, line and column of the reported code.

## Frameworks & Policies

FXSEC includes built-in profiles for commonly used FiveM frameworks and libraries:

- **QBCore**
- **Qbox**
- **ESX** (Legacy)
- **ox_lib**
- **ox_inventory**
- **qb-inventory**
- **oxmysql** (including its `exports.oxmysql` API and the mysql-async compatible `MySQL.Async`/`MySQL.Sync` functions)

These profiles provide API contracts used by the analyzer to recognize framework core objects (such as `exports['qb-core']:GetCoreObject()` or the legacy `TriggerEvent('esx:getSharedObject', ...)`), player lookups, network callbacks, permission checks, job and group fields and sensitive operations such as money and inventory changes, including the argument position of each value.

### Custom Policies

FXSEC supports custom JSON policies, allowing developers to extend framework recognition without modifying the Rust source code or rebuilding the analyzer.

Custom policies can define:

- Framework core object factories and acquisition events.
- Player lookup functions and the player's job and permission group fields, including getters such as ESX `xPlayer.getJob().name`.
- Network callback signatures.
- Server calls that return a client's reply, such as ox_lib `lib.callback.await`.
- Permission checks equivalent to `IsPlayerAceAllowed`.
- Database calls that execute SQL text, and the table columns that hold money, jobs, or inventories, so a client value written to them through a parameterized query is reported.
- Inventory count reads, such as ox_inventory `Search(source, 'count', item)`, and item checks, such as qb-inventory `HasItem(source, item, amount)` and Qbox `Player.Functions.HasItem` with a list or map of items.
- Server configuration tables, such as `Config`.
- Money and inventory operations, as functions or as player object methods, with their argument roles.
- Resource-specific cooldown checks.
- Directories excluded from scanning.

For example, a developer using a custom framework can define its API contracts in a JSON policy and use them during analysis.

Policies are declarative configuration. They extend the framework knowledge available to FXSEC but cannot introduce new analysis algorithms or execute custom code.

Custom policies can be loaded alongside the built-in profiles and combined with other policy files.

See [Custom Policy Files](docs/POLICY.md) for the JSON format, supported contracts, validation rules and examples.

## Scope and Limitations

FXSEC004 is a bounded static analysis, not a proof of security. It follows direct data flows inside each handler, the functions written inside it, such as the callback of an asynchronous database query or `SetTimeout`, local functions it declares, whether it calls them or passes them by name, and the helpers it calls, including the values those helpers return: same-file local functions, global functions declared at file level in any server file, and functions of module tables, such as `function Bank.deposit(...)` or `function Shop:pay(...)`, called the way they are declared. It also follows `TriggerEvent` into the resource's local-only handlers of that event, and calls to the resource's own exports, `exports[GetCurrentResourceName()]:Name(...)`. A call it does not model, such as `math.floor(amount)`, keeps client data client-controlled, and so do the varargs `...` of a network event or of a helper that received client data. It recognizes the guards and framework APIs described by its policies, also when a helper returns the guard, as in `function IsAdmin(src) return IsPlayerAceAllowed(src, 'admin') end`. Event names built at runtime are not evaluated, but inline handlers registered under them are analyzed, and so are handlers kept in a static table and registered in a `pairs` loop. Indirect calls, cross-resource state, and APIs without a policy contract are not modeled.

A scan without findings means that FXSEC found none of the patterns it models; it does not mean that a resource is safe. When the analyzer reaches an internal limit it reports an `[analysis-incomplete]` finding instead of treating the unanalyzed code as clean. When client data reaches an export of a resource that no policy describes, such as `exports.my_inventory:GiveItem(source, item)`, it reports an `[unmodeled-export]` note at INFO severity: FXSEC cannot tell whether that call changes money, items, or permissions until a policy describes it. Client data passed to a call through a table FXSEC cannot resolve, such as a module table it does not follow or a framework without a contract (`Economy.Pay(source, amount)`), is noted the same way as `[unresolved-call]`. Client data sent to every player with `TriggerClientEvent(name, -1, ...)` is noted as `[client-broadcast]`, since each receiving client must escape it before it displays it, as in chat or NUI. Review business decisions, such as whether a price is fair or a permission is reserved for administrators, manually.

FiveM server natives are sinks too. Client data reaching weapon and ammunition natives such as `GiveWeaponToPed`, health and armour natives, or the model of `CreateVehicle`, `CreatePed` or `CreateObject` is reported, and so is a weapon native with no authorization guard. A client-chosen entity, such as `NetworkGetEntityFromNetworkId(netId)`, reported as `[client-entity]`, may be deleted, moved or frozen only after a check that the client owns it, `NetworkGetEntityOwner(entity) == source`, or that the triggering player stands within a fixed distance of it, `#(GetEntityCoords(entity) - GetEntityCoords(GetPlayerPed(source))) <= 5.0`, directly or through locals. A check of the entity's type or model, `GetEntityType(entity) == 2` or `Config.models[GetEntityModel(entity)]`, limits which kind of entity but not which one, so the finding stays at Low severity for review.

State bags are sinks as well: client data written to `Player(id).state`, `Entity(entity).state` or `GlobalState`, directly or through a local such as `local state = Player(src).state`, with `:set` or by assigning a field, is reported at Medium severity, since other scripts trust what the server writes there, and so is a write to the state bag of a player or entity the client chose. A write under a key the client chooses, or under a key a policy declares that other scripts trust, such as Qbox's `isLoggedIn`, is reported at High severity.

`source` is a global that FiveM sets for each event, so after a handler yields, another event may have changed it. A read of `source` after `Wait`, `Citizen.Await`, a `.await` call, a client reply the call returns, such as `ESX.AwaitClientCallback`, or a call a policy declares yielding, such as oxmysql's `_async` exports, in a later iteration of a loop that waits, or inside a deferred callback such as `SetTimeout`, an asynchronous database callback, or a callback a policy declares deferred, such as `ESX.SetTimeout`, is reported as `[stale-source]`. A copy taken first, as `local src = source`, keeps naming the triggering player.

Validation that stops the handler counts like an early return: `assert(cond, message)` and a branch that ends in `error(...)` narrow the rest of the handler as `if not cond then return end` would, for authorization, distance and range checks. So does a helper that checks its arguments that way on every path back to the caller, as `validateAmount(amount)`, and a validator used as a condition, as `if not isValidAmount(amount) then return end`, when every return the caller continues from bounds the value, unless the helper assigns the parameter it checked. A type check and a later range check bound a value together. A range check is recognized however the condition is written, as `type(amount) ~= 'number' or amount < 1 or amount > 100` or `not (type(amount) == 'number' and amount >= 1 and amount <= 100)`, and clamp functions declared by a policy, such as ox_lib's `lib.math.clamp`, bound a value as `math.max` and `math.min` with static limits do.

A reward in one event that depends on state another event set is credited with that event's guards. When a finishing handler checks an entry for the triggering player, as `if not ActiveJobs[src] then return end`, directly, through a local bound to it, or by reading one of its fields, and clears it before the event can run again, it pays at most once per entry, so its reward is as protected as the places that set entries. FXSEC credits it only when it sees every assignment of a true value to that table in the server files, each in an analyzed handler, keyed by the triggering player, and protected by a cooldown with a distance or authorization guard, or by the entry of another such table, as in a job with several stages. The entry may be cleared before or after the reward, in the handler, in a helper that clears it on every path back to the caller, or in a helper used as the condition that returns true only after clearing it, as `if not consumeJob(src) then return end`, as long as no path leaves the event, yields, or reaches an `assert` or `error` between the check and the clear. A table passed to a function, bound to another name, given methods, or set from a thread withholds the credit, and so does a table of the same name anywhere in the resource. A start that only charges a fee is not a guard: whether a reward larger than the fee is acceptable is a business decision.

Server commands registered with `RegisterCommand` are analyzed like network events: any player can run one, and its arguments are client data. A command registered with `true` as its restricted flag, written there or held by a name that holds nothing else, runs only for players allowed its `command.<name>` ACE, so it is treated like a verified ACE check; FXSEC cannot see whether `server.cfg` grants that ACE broadly. Code that runs only when `source` is `0`, the server console, is treated the same way.

Parameterized SQL writes are checked against the columns policies declare sensitive: a client value written to one, including any placeholder of a JSON function such as `JSON_SET(money, '$.cash', ?, '$.bank', ?)`, is reported, and so is a statement that changes a sensitive column of a row the client names through a column a policy declares names the row's owner, as `WHERE citizenid = ?`, unless the `WHERE` clause also matches the triggering player's own identity. Tables no policy describes, such as those of a creator resource, are not checked, since saving what a client designed is often the resource's purpose.

Money and inventory operations that use client-selected values behind a verified ACE or framework permission check are reported at Low severity and marked for manual review, since they are usually intended administrative tools. Injection findings, such as SQL or command execution, keep their severity behind a privilege check.

FXSEC001 folds constant keys within fixed bounds, and it does not track values through table fields, function returns or user-defined decoders. HTTP-sourced code is tracked only through inline `PerformHttpRequest` callbacks.

Known gaps and planned work are listed in the [roadmap](ROADMAP.md).

## Output

- **Text** for terminal use.
- **JSON** for scripts and other tools.
- **SARIF** for static analysis reporting workflows.

The text output includes source locations so findings can be traced back to the relevant code. JSON and SARIF can be used to process results outside FXSEC.
