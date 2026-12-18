# Custom Policy Files

Policy files that extend its built-in framework knowledge and scan configuration. This allow developers to describe framework APIs, network callbacks, player lookups, sinks, cooldown patterns, and excluded directories without modifying FXSEC's Rust source code.

> Policies are declarative configuration. They describe contracts that the analyzer already understands; they cannot introduce new analysis algorithms or execute custom code.

## Policy Format

Every policy document must declare a version:

```json
{
    "version": 2
}
```

The current supported format is **version 2**. Documents using other versions are rejected.

Unknown fields are also rejected. This helps detect misspelled properties and unsupported configuration instead of silently ignoring them.

A policy can contain the following sections:

| Section      | Purpose                                                  |
| ------------ | -------------------------------------------------------- |
| `scan`       | Configure directories excluded from scanning.            |
| `cooldowns`  | Describe resource-specific cooldown check and arm calls. |
| `server_config` | Name the global tables that hold server configuration. |
| `frameworks` | Declare framework API contracts.                         |

All sections are optional.

## Framework Contracts

The `frameworks` section describes APIs that FXSEC should recognize during analysis.

An API without a contract is not a sink, so a handler that pays through it produces no finding. To make that gap visible, FXSEC reports an `[unmodeled-export]` note at INFO severity when client data reaches an export of a resource, `exports.<resource>:<name>(...)`, and no contract of any kind names an export of that resource. Once one contract names an export of the resource, its other exports are taken as described. Likewise, client data passed to a call through a table, such as `MyCore.Pay(source, amount)`, is reported as an `[unresolved-call]` note when no contract names a target below that table and FXSEC cannot follow the call. Lua's standard tables, `Citizen`, `json`, configuration roots, player objects, and handler locals are not noted, and neither is a bare global function: resources do not share globals, so one the resource does not define is a native.

Each entry has an `id` and can contain these types of contracts:

- `callbacks`
- `client_replies`
- `clamps`
- `player_lookups`
- `sinks`
- `player_methods`
- `core_objects`
- `player_job_fields`
- `player_group_fields`
- `permission_checks`
- `sql_queries`
- `sql_transactions`
- `sensitive_columns`
- `inventory_counts`
- `inventory_checks`
- `deferred_callbacks`
- `yielding_calls`
- `sensitive_state_keys`

### Framework ID

Every framework entry requires an identifier:

```json
{
    "id": "my_framework"
}
```

IDs must contain only ASCII letters, numbers, underscores, and hyphens.

### Player Lookups

Player lookups identify APIs used to retrieve a player object.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "player_lookups": ["exports.my_framework.GetPlayer"]
        }
    ]
}
```

FXSEC uses these declarations to recognize player lookup operations during analysis.

### Core Objects

Frameworks often hand their API to resources through a factory call, for example `local QBCore = exports['qb-core']:GetCoreObject()`. Without a contract, that local shadows the global `QBCore`, and FXSEC cannot prove that `QBCore.Functions.CreateCallback` is still the framework's registration API.

`core_objects` declares such factories and the framework root they return:

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "core_objects": [
                { "factory": "exports.my-framework.GetCoreObject", "root": "MyFramework" }
            ],
            "callbacks": [
                { "target": "MyFramework.RegisterCallback", "signature": "source_payload" }
            ]
        }
    ]
}
```

A local or global assigned from the factory call refers to the `root` table, whatever its name: `local Core = exports['my-framework']:GetCoreObject()` makes `Core.RegisterCallback` a recognized registration. Static bracket keys and both `:` and `.` calls match. Export segments of `factory` may contain `-`, as resource names do.

The binding is not recognized when `exports` is shadowed, when the call result is indexed further (`GetCoreObject().Shared`), or after the variable or the callback field is reassigned.

Older resources obtain the object through a local event instead: the framework's handler passes it to a callback, as in `TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)`. Declare such an event with `event` instead of `factory`:

```json
{ "event": "esx:getSharedObject", "root": "ESX" }
```

FXSEC then runs an inline callback passed to `TriggerEvent` with that event name immediately, with its first parameter holding the `root` table, so `ESX = obj` (to a global or to a local such as `local ESX = nil`) keeps `ESX.RegisterServerCallback` recognized. The event name must be a string literal or a local constant, `TriggerEvent` must not be shadowed, and the callback must be an inline function; a callback passed by name, or acquisition inside a loop that waits for the object, is not modeled. Each core object entry declares exactly one of `factory` and `event`.

The bundled profiles declare `esx:getSharedObject` (ESX) and `QBCore:GetObject` (QBCore). Current versions of both frameworks expose the object through exports; the events are kept for resources written against older versions.

Inside a handler, a name that held the framework table when the handler was registered stays an alias of it: after `local Core = exports['qb-core']:GetCoreObject()`, `Core.Functions.GetPlayer`, `Core.Functions.HasPermission` and other calls match the contracts declared under `QBCore`. A file-level alias of a part of the table, such as `local Functions = QBCore.Functions`, works the same way. The alias does not apply when the handler declares a local or a parameter with that name, or assigns to it; a reassignment at file level after the handler was registered is not tracked.

### Player Job Fields

A job check on a server-side player, such as `if player.PlayerData.job.name ~= 'police' then return end`, is accepted as authorization. `player_job_fields` declares where a framework's player object stores the job name, relative to the player:

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "player_lookups": ["MyFramework.GetPlayer"],
            "player_job_fields": ["job.name"]
        }
    ]
}
```

A field may also hold a job category that the framework copies from the job definition: the built-in QBCore and Qbox profiles declare `PlayerData.job.type`, so `player.PlayerData.job.type ~= 'leo'` is a job check too. A field that does not name a job, such as the grade or the duty flag, is not authorization on its own.

A segment ending in `()` is a getter called with no arguments, so `"getJob().name"` matches ESX's `xPlayer.getJob().name`. Getters must be called with `.` and an empty argument list; `xPlayer:getJob()` or `xPlayer.getJob('police')` does not match.

The player must come from a configured lookup for the triggering client, and the field must be compared with a string literal (`==` on the guarded path, or `~=` followed by a return). A field written by the handler, or a write to one of its parents, is not accepted. Because a getter can return any part of the player object, a path through a getter is not accepted after the handler writes any field of that player. A local or global bound to part of the path, such as `local job = xPlayer.getJob()`, `local data = player.PlayerData` or `local name = xPlayer.job.name`, still refers to the player's field: `job.name ~= 'police'` is accepted. A write through that variable, such as `job.name = 'police'`, counts as a write to the player. The binding is dropped when the variable is reassigned, leaves its scope, is bound in only one branch, or when the player variable is reassigned.

### Player Group Fields

`player_group_fields` declares where a player object stores its permission group, with the same path syntax as job fields:

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "player_lookups": ["MyFramework.GetPlayer"],
            "player_group_fields": ["group", "getGroup()"]
        }
    ]
}
```

A comparison of a group field of the triggering client's player with a string literal, such as `if xPlayer.getGroup() ~= 'admin' then return end`, is accepted as authorization and as a verified privilege, like a permission check. FXSEC does not know which group names are reserved for staff, so the manual review described under [Permission Checks](#permission-checks) applies. A path cannot be both a job field and a group field.

### Permission Checks

`permission_checks` declares framework functions with the same contract as the `IsPlayerAceAllowed` native: they return true only when the given player holds the named permission.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "permission_checks": [
                {
                    "target": "MyFramework.HasPermission",
                    "arguments": { "identity": 1, "permission": 2 }
                }
            ]
        }
    ]
}
```

A check authorizes the path it guards only when `identity` is the triggering `source` (or a direct alias) and `permission` is a string literal. Checking a client-selected player or a client-chosen permission name is reported as `guard-on-client-data`. Like ACE, a declared permission check also counts as the administrative privilege that can authorize an explicit reward.

On a path guarded by a verified ACE or permission check, a client-selected amount, item, or recipient of a money or inventory operation is usually an intended administrative tool, such as an admin menu that gives money to a chosen player. FXSEC cannot tell whether the permission name is reserved for trusted staff, so these findings are not dropped: they are reported at Low severity with a request for manual review. SQL, command, HTTP, and file findings keep their severity behind a privilege check. A condition that a client value can satisfy on its own, such as `IsPlayerAceAllowed(source, 'admin') or isAdmin`, is not a verified privilege.

### Inventory Counts

`inventory_counts` declares calls that return how many units of an item a player holds. A count check proves that a later removal of the same item cannot fail, so it counts as payment even when the removal's return value is not checked:

```lua
if exports.ox_inventory:Search(source, 'count', 'iron') >= 2 then
    exports.ox_inventory:RemoveItem(source, 'iron', 2)
    exports.ox_inventory:AddItem(source, 'lockpick', 1)
end
```

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "inventory_counts": [
                { "target": "MyFramework.GetItemCount", "arguments": { "recipient": 1, "item": 2 } },
                {
                    "target": "MyFramework.Search",
                    "arguments": { "recipient": 1, "item": 3 },
                    "selector": { "position": 2, "value": "count" },
                    "item_lists": true
                },
                { "method": "getInventoryItem", "arguments": { "item": 1 }, "field": "count" }
            ]
        }
    ]
}
```

Each entry declares either a `target` function, which needs a `recipient` argument, or a `method` on a player object returned by a configured lookup, whose receiver is the counted player. `field` names the field of the result that holds the count, as in ESX `xPlayer.getInventoryItem('iron').count`. `selector` requires a string literal at a given argument position, as `Search` does for its `'count'` mode. `item_lists` declares that the item argument may also be a table of item names, and that the result is then a table mapping each lowercase name to its count, as ox_inventory `Search(source, 'count', { 'iron', 'wood' })` returns; `item_lists` cannot be combined with `field`.

A count check is accepted when it reads the triggering player's count of a server-fixed item and compares it with a number, directly or through a local such as `local count = ...GetItemCount(source, 'iron')`; for example `>= 2`, or `< 2` followed by a return. The next removal of that item from the triggering player, of at most the proven count, pays for one fixed grant. The proof ends after that removal, after a `Wait`, and when the local is reassigned. The bundled profiles declare ox_inventory `GetItemCount` and `Search` in `'count'` mode, and ESX `getInventoryItem(...).count`.

With `item_lists`, a count read from the result table, such as `counts.iron` after `local counts = ...Search(source, 'count', { 'iron', 'wood' })` or `...Search(...).iron`, is a count of that item. The table must list at least two string literals, each in lower case and not a `weapon_` name, because the result is keyed by the lowercased name (uppercased for weapons); a read key that is not listed proves nothing. Writing any field of the table ends the proof for it.

The proof also ends, for every name bound to that item, when the item is removed, and for every item when an item that is not server-fixed is removed.

### Inventory Checks

`inventory_checks` declares calls that return a true value only when a player holds at least a given amount of one item, such as qb-inventory `HasItem`. A true check is a count check of that amount, so it pays for the unchecked removal that follows, as described under Inventory Counts:

```lua
if not exports['qb-inventory']:HasItem(source, 'iron', 2) then return end
exports['qb-inventory']:RemoveItem(source, 'iron', 2)
exports['qb-inventory']:AddItem(source, 'lockpick', 1)
```

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "inventory_checks": [
                { "target": "MyFramework.HasItem", "arguments": { "recipient": 1, "item": 2, "amount": 3 } },
                { "method": "Functions.HasItem", "arguments": { "item": 1, "amount": 2 } }
            ]
        }
    ]
}
```

`target` and `method` work as in `inventory_counts`. `amount` is the position of the required amount. When the call omits it, the check proves one unit; when present, it must be a static number of at least 1, because some implementations accept any inventory for a zero or negative amount. The check may also be bound to a local, as in `local hasIron = ...HasItem(...)` followed by `if not hasIron then return end`.

By default only a single item name is modeled. A table of items is not accepted, because qb-inventory counts matching inventory slots rather than distinct names, so two slots of iron pass a check for `{ 'iron', 'wood' }`.

`item_lists: true` declares a check that verifies a table of items name by name. The item argument may then be a list of fixed item names, each needing `amount` units (one when the amount is omitted), or a map from item name to a static required count of at least 1, as in `{ iron = 2, ['wood'] = 1 }`; a present `amount` replaces every count of a map. A true check proves each listed count. A table that is empty, repeats an item, mixes listed and keyed fields, or holds a value that is not fixed proves nothing.

`lookups` limits a `method` contract to player objects returned by the listed `player_lookups`, which must be declared. This lets two frameworks declare different contracts for the same method name. For a player returned by one of those lookups, a scoped contract takes precedence over an unscoped contract for the same method; a scoped contract does not apply to other players. Contracts for the same method conflict when their scopes overlap and they differ. A `target` contract cannot have `lookups`.

```json
{ "method": "Functions.HasItem", "arguments": { "item": 1, "amount": 2 }, "item_lists": true, "lookups": ["exports.qbx_core.GetPlayer"] }
```

The bundled profiles declare `exports['qb-inventory']:HasItem`, QBCore `QBCore.Functions.HasItem` and `exports['qb-core']:HasItem`, and `Player.Functions.HasItem` for QBCore and Qbox. Only the Qbox contract has `item_lists`, and only for players returned by `exports.qbx_core:GetPlayer` or `GetPlayerByCitizenId`. Qbox checks each name with `GetItemCount`. A player returned by `QBCore.Functions.GetPlayer` keeps the single-item contract, because the same code can run on qb-core.

### SQL Queries

`sql_queries` declares database calls that execute one of their arguments as SQL text. FXSEC reports `sqli` when client-controlled data reaches that argument, for example through concatenation or `string.format`. With `parameters`, the position of the table of values bound to the query's placeholders, FXSEC also checks which columns a parameterized write sets; see [Sensitive Columns](#sensitive-columns).

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "ghmattimysql",
            "sql_queries": [
                { "target": "exports.ghmattimysql.execute", "arguments": { "query": 1, "parameters": 2 } }
            ]
        }
    ]
}
```

Targets are matched exactly; there is no prefix matching. Export calls with a static bracket key, such as `exports['oxmysql']:query(...)`, match the dotted target `exports.oxmysql.query`.

The bundled `oxmysql` profile covers the `MySQL` library (`query`, `single`, `scalar`, `update`, `insert`, `prepare`, and `rawExecute`, plain and `.await`), the mysql-async compatible `MySQL.Async.*` and `MySQL.Sync.*` functions (`fetchAll`, `fetchScalar`, `fetchSingle`, `execute`, `insert`, `prepare`), and the `exports.oxmysql` exports with their `_async` variants. The profile also declares the transaction functions; see below.

### SQL Transactions

`sql_transactions` declares database calls that run several statements at once, such as oxmysql's `MySQL.transaction(queries, parameters, cb)`. `queries` is the position of the table of statements and `parameters`, optional, the position of the parameters they share. Each statement may be SQL text, which uses the shared parameters, a pair `{ sql, params }`, or a table `{ query = sql, parameters = params }`, where `values` may replace `parameters`. FXSEC reports `sqli` for client data in the text of a statement, or for a table of statements the client supplies, and checks each parameterized statement for client values written to [sensitive columns](#sensitive-columns). Statements in a table built elsewhere are not read.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_database",
            "sql_transactions": [
                { "target": "Db.transaction", "arguments": { "queries": 1, "parameters": 2 } }
            ]
        }
    ]
}
```

The bundled `oxmysql` profile declares `MySQL.transaction` and `MySQL.transaction.await`, the compatible `MySQL.Async.transaction` and `MySQL.Sync.transaction`, and the exports `exports.oxmysql.transaction`, `transaction_async` and `transactionSync`, as oxmysql's source defines them.

### Sensitive Columns

`sensitive_columns` names the columns of a database table that hold money, items, jobs, groups, or similar player state, which a client must not choose directly. When a parameterized write with static SQL text sets one of them from client data, FXSEC reports `client-value-to-sink` at High severity, or at Low behind a verified ACE check. Writes to other columns, such as a saved appearance, are not reported. With `owner_columns`, the columns that name the player a row belongs to, a statement that changes a sensitive column of a row the client names through one of them, as `UPDATE players SET money = ? WHERE citizenid = ?` with a client `citizenid`, is reported as `client-identity` at High severity, or at Low behind a verified ACE check, unless its `WHERE` clause joins with `AND` a filter on an owner column that holds the triggering player's own identity. Tables no policy declares, such as those a creator resource saves client designs to, are not checked.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "sensitive_columns": [
                { "table": "characters", "columns": ["cash", "bank", "job"], "owner_columns": ["owner_id"] }
            ]
        }
    ]
}
```

FXSEC reads `UPDATE table SET column = ?, ...` and `INSERT INTO table (columns) VALUES (...)`, with `?` or named `@name` and `:name` placeholders, including a value such as `money + ?`; a value with several placeholders, such as `JSON_SET(money, '$.cash', ?, '$.bank', ?)`, writes each of them to the column. In `UPDATE` statements it also reads the `column = ?` filters of the `WHERE` clause. It needs the parameters as a table constructor in the call; other statements and values are not read. Table and column names are matched without regard to case. Several profiles may each declare columns of the same table.

The bundled profiles declare the `players` columns `money`, `job`, `gang`, `metadata`, and `inventory` for QBCore and Qbox, Qbox's `player_groups` columns `group`, `type`, and `grade`, and for ESX the `users` columns `accounts`, `group`, `inventory`, `job`, `job_grade`, `loadout`, and `metadata`, and the `addon_account_data` column `money`, as their bundled SQL schemas define them. The owner columns are `citizenid` and `license` for `players`, `citizenid` for `player_groups`, `identifier` for `users`, and `owner` for `addon_account_data`.

### Network Callbacks

Callbacks describe APIs used to register network-accessible handlers.

Each callback requires a target and a supported signature.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "callbacks": [
                {
                    "target": "MyFramework.RegisterCallback",
                    "signature": "source_payload"
                }
            ]
        }
    ]
}
```

Supported signatures:

| Signature              | Description                                                |
| ---------------------- | ---------------------------------------------------------- |
| `source_payload`       | Callback receives the source and payload.                  |
| `source_reply_payload` | Callback receives the source, reply function, and payload. |

Only signatures explicitly supported by FXSEC can be declared.

### Clamps

`clamps` declares functions that return a value limited to a range, such as ox_lib's `lib.math.clamp(value, lower, upper)`. When client data is clamped between two static finite numbers, FXSEC treats the result as a bounded client value, as it does for `math.max(lo, math.min(value, hi))`: the client still chooses within the range, so money or item grants are reported at most at Medium severity instead of as unbounded client values. A clamp with a bound the code computes is not credited.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_utils",
            "clamps": [
                { "target": "Utils.clamp", "arguments": { "value": 1, "lower": 2, "upper": 3 } }
            ]
        }
    ]
}
```

The three positions must differ. Declare a clamp only if it always returns a number between its bounds, whichever order they come in, including for NaN: a function that returns its input unchanged when it is not a number does not qualify. The bundled `ox_lib` profile declares `lib.math.clamp` and `math.clamp`, which ox_lib installs in the global `math` table.

### Client Replies

Client replies describe server calls that ask a client for a value, such as ox_lib `lib.callback.await(name, playerId)`. The client chooses the reply, so FXSEC treats the call's result as client data. With `callback`, the function passed at that one-based argument position receives the reply, and its parameters are client data too.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "client_replies": [
                { "target": "MyFramework.AskClient", "callback": 3 },
                { "target": "MyFramework.AwaitClient" }
            ]
        }
    ]
}
```

The bundled profiles declare `lib.callback` and `lib.callback.await` for ox_lib, `QBCore.Functions.TriggerClientCallback` for QBCore, and `ESX.TriggerClientCallback` and `ESX.AwaitClientCallback` for ESX.

A client reply contract without `callback` returns the client's answer, so the call waits for it: a read of `source` after it is reported as stale, as after `Wait`.

Functions written inside a handler, such as the callback of an asynchronous database query or the body of `SetTimeout`, and local functions passed by name, are analyzed with the values and guards the handler has where the function is written. Their parameters are unknown values unless a client reply contract describes them.

### Deferred Callbacks

`deferred_callbacks` declares calls that run the function passed at the one-based position `callback` later, after the calling code has moved on, as a timer does. Inside that function `source` may name another player, so a read of it is reported as `[stale-source]`. `SetTimeout`, `CreateThread`, `PerformHttpRequest` and asynchronous SQL calls are built in.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "deferred_callbacks": [
                { "target": "MyFramework.SetTimeout", "callback": 2 }
            ]
        }
    ]
}
```

The bundled `esx` profile declares `ESX.SetTimeout`.

### Yielding Calls

`yielding_calls` lists call targets that may suspend the handler until something else happens, as `Wait` does. After one of them, `source` may name another player. `Wait`, `Citizen.Wait`, `Citizen.Await` and any `.await` call are built in.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "yielding_calls": ["MyFramework.WaitForPlayer"]
        }
    ]
}
```

The bundled profiles declare ox_lib's `lib.waitFor`, oxmysql's `MySQL.Sync` functions, and its `_async` and `transactionSync` exports.

### Sensitive State Keys

`sensitive_state_keys` lists state bag keys that other scripts trust as server state. A client value written under one of them is reported at High severity instead of Medium. A key is 1 to 64 visible ASCII characters and matches exactly.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "sensitive_state_keys": ["isAdmin", "dutyStatus"]
        }
    ]
}
```

The bundled `qbox` profile declares `isLoggedIn`.

### Sinks

Sinks identify operations that modify sensitive application state.

Each sink requires a target, a supported kind, and the positions of the arguments it consumes.

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "sinks": [
                {
                    "target": "MyFramework.AddMoney",
                    "kind": "money_add",
                    "arguments": { "recipient": 1, "account": 2, "amount": 3 }
                }
            ]
        }
    ]
}
```

This declares `MyFramework.AddMoney(playerId, account, amount, ...)`. FXSEC never infers argument positions from the number of arguments in a call: a trailing `reason` or metadata argument does not move the amount.

Export targets are written with dots: `exports['qb-inventory']:AddItem(...)` matches `exports.qb-inventory.AddItem`. Only the resource segment after `exports` may contain `-`.

Supported sink kinds:

| Kind               | Description                        |
| ------------------ | ---------------------------------- |
| `money_add`        | Adds money to a player.            |
| `money_remove`     | Removes money from a player.       |
| `money_set`        | Sets a player's balance to an amount. |
| `inventory_add`    | Adds an item to an inventory.      |
| `inventory_remove` | Removes an item from an inventory. |

#### Argument Roles

`arguments` maps roles to **one-based** Lua argument positions (the first argument is `1`):

| Role        | Meaning                                    | Money sinks | Inventory sinks |
| ----------- | ------------------------------------------ | ----------- | --------------- |
| `recipient` | Identity of the affected player.           | Optional    | Optional        |
| `account`   | Account or money type, such as `'cash'`.   | Optional    | Not allowed     |
| `amount`    | Money amount or item count.                | Required    | Optional        |
| `item`      | Item name.                                 | Not allowed | Required        |

Positions must be between 1 and 16 and distinct. Arguments that are not declared are not evaluated. A client-controlled `recipient` is reported as `client-identity`; a client-controlled `amount` or `item` is reported as `client-value-to-sink`.

A `money_set` sink with a client-controlled amount is reported like a `money_add`. A balance set to a server value is not reported as an `unguarded-reward`, because the change depends on the previous balance, and a `money_set` is never accepted as a payment.

The roles also drive the bounded purchase model: a checked `money_remove` from the triggering player (`recipient` is `source`, `account` is a literal string when declared) is accepted as payment, and the grant must give one unit (`amount` is `1`) to that same player.

A grant whose amount and item are fixed by the server, such as `exports.ox_inventory:AddItem(source, 'money', 500)` or `Config.Reward`, is a reward that the client can trigger repeatedly. A money reward is reported as `unguarded-reward` unless an ACE or permission check, or an authorization or distance guard together with a cooldown, protects it. A distance guard compares the distance between the triggering player's position and a server position with `<`, `<=`, `>` or `>=`; the distance is `#(coords - point)`, or `Vdist`, `Vdist2` or `GetDistanceBetweenCoords` over the `x`, `y` and `z` fields of a local holding the player's position, and it may be kept in a local first. An item reward follows the rule for weapons instead: a verified authorization, such as a job or permission check, is enough, and so is a checked fixed payment earlier in the handler. Without one of these guards, an item reward is reported as `unguarded-reward`, and a weapon as `missing-authorization`.

A checked fixed payment is either a checked `money_remove` of a fixed positive price or a checked removal of a server-fixed item and positive amount through a sink marked `verifies_sale_removal` (see below), both from the triggering player. It pays for one later grant of a server-fixed item or amount to that player, which covers crafting (`if not exports.ox_inventory:RemoveItem(source, 'iron', 2) then return end` before `AddItem(source, 'lockpick', 1)`) and fixed-price sales to the server. A second grant needs another payment. An unchecked removal, a removal with a client-chosen item or amount, or one from another player pays for nothing. Whether the rate is fair is a business decision that FXSEC does not evaluate.

### Player Methods

Many frameworks return a player object whose methods change money or inventory, such as `Player.Functions.AddMoney('cash', amount)`. `player_methods` describes those methods by their path below the player object:

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "player_lookups": ["MyFramework.GetPlayer"],
            "player_methods": [
                {
                    "method": "Functions.AddMoney",
                    "kind": "money_add",
                    "arguments": { "account": 1, "amount": 2 }
                },
                {
                    "method": "Functions.AddItem",
                    "kind": "inventory_add",
                    "arguments": { "item": 1, "amount": 2 }
                }
            ]
        }
    ]
}
```

The receiver is the affected player, so player methods cannot declare a `recipient`. Positions do not count the receiver, also for `player:Method(...)` calls.

A method is recognized only when its receiver holds the result of a configured player lookup in the analyzed handler, for example `local xPlayer = ESX.GetPlayerFromId(source)`. Any other receiver, including a global whose value the handler does not establish, is not treated as a player; this keeps unrelated APIs with the same method name, such as `Bank.addMoney(amount)`, out of the sink catalog. When the same method path is declared by several frameworks, the declarations must be identical.

#### Sale Removal Verification

Inventory removal sinks can optionally declare `verifies_sale_removal`:

```json
{
    "target": "MyFramework.RemoveItem",
    "kind": "inventory_remove",
    "arguments": { "recipient": 1, "item": 2, "amount": 3 },
    "verifies_sale_removal": true
}
```

This property is only valid for `inventory_remove` sinks and player methods.

It declares that the call returns a true value only when it removed the items, so a checked call proves the removal. The bundled profiles declare it for ox_inventory and qb-inventory `RemoveItem`, ESX `removeInventoryItem`, and the QBCore/Qbox `Player.Functions.RemoveItem` method. A version of a removal that returns nothing never satisfies the check, so it cannot hide a grant. FXSEC uses it for catalog-priced sales and for fixed-rate exchanges such as crafting. It does not automatically make a call safe or establish that the surrounding event is properly authorized. Removals without this property, such as one whose return value does not report success, are not accepted as payment.

## Complete Framework Example

The following example combines player lookups, callbacks, and sinks in one policy:

```json
{
    "version": 2,
    "frameworks": [
        {
            "id": "my_framework",
            "player_lookups": ["exports.my_framework.GetPlayer"],
            "callbacks": [
                {
                    "target": "MyFramework.RegisterCallback",
                    "signature": "source_payload"
                }
            ],
            "sinks": [
                {
                    "target": "MyFramework.AddMoney",
                    "kind": "money_add",
                    "arguments": { "recipient": 1, "account": 2, "amount": 3 }
                },
                {
                    "target": "MyFramework.RemoveItem",
                    "kind": "inventory_remove",
                    "arguments": { "recipient": 1, "item": 2, "amount": 3 },
                    "verifies_sale_removal": true
                }
            ],
            "player_methods": [
                {
                    "method": "Functions.RemoveMoney",
                    "kind": "money_remove",
                    "arguments": { "account": 1, "amount": 2 }
                }
            ]
        }
    ]
}
```

You can combine multiple framework entries in the same document.

## Cooldown Policies

Cooldown policies describe resource-specific calls used to check and activate cooldowns.

A policy is needed only for cooldowns kept behind calls. FXSEC recognizes, without a policy, a table indexed by the triggering player that is checked against a server clock, `GetGameTimer()` or `os.time()`, and armed on the same path, in either of two forms:

- the end of the cooldown: `if (cd[src] or 0) > os.time() then return end` and then `cd[src] = os.time() + 30`;
- the last use: `if lastUse[src] and os.time() - lastUse[src] < 30 then return end` and then `lastUse[src] = os.time()`.

The check and the write must use the same form. The check may also live in a same-file helper, such as `if onCooldown(src) then return end`.

```json
{
    "version": 2,
    "cooldowns": [
        {
            "resource": "delivery",
            "check": "Cooldown.IsActive",
            "arm": "Cooldown.Start"
        }
    ]
}
```

Each entry requires:

| Field      | Description                                          |
| ---------- | ---------------------------------------------------- |
| `resource` | Resource name to which the contract applies.         |
| `check`    | Function used to check whether a cooldown is active. |
| `arm`      | Function used to activate the cooldown.              |

The check and arm targets must be different.

Resource names and API targets must follow the supported identifier format.

## Server Configuration

Resources keep their settings in a global table whose name is a script convention, not a FiveM rule: `Config` is common, but `Shared`, `cfg`, or `SV` are also used. `server_config` names those tables:

```json
{
    "version": 2,
    "server_config": [
        { "root": "Shared" },
        { "root": "SV", "resource": "my_shop" }
    ]
}
```

A root without `resource` applies to every scanned resource; with `resource`, only to the resource directory of that exact name. The bundled `conventions` profile declares `Config` globally.

Values read from a configuration root are trusted server data: a reward such as `Config.Reward` is evaluated as a server-configured amount, and a lookup `<root>.<table>[item]` with static field names and a client-selected `item` can act as the shop catalog of a verified purchase. The same lookup used as a condition, as in `if not Config.AllowedItems[item] then return end`, makes `item` an allow-listed client choice: a grant of it is evaluated as an item reward, reported as `unguarded-reward` unless guards protect it, instead of a client-controlled item. Only the key the grant uses is validated: a condition such as `if Config.Jobs[data.job] then` still lets the client claim a job, and is reported as `guard-on-client-data`. A handler local or parameter with the root's name, or a table on the path rebound by the handler, is not configuration. Undeclared tables are treated as unknown values.

FXSEC trusts that the table is loaded from server or shared scripts and that clients cannot write the server's copy; it does not verify how the configuration is populated.

## Scan Configuration

The `scan` section allows directories to be excluded from scanning.

```json
{
    "version": 2,
    "scan": {
        "exclude_directories": ["vendor", "third_party/cache"]
    }
}
```

Excluded paths must be relative paths using forward slashes.

The following are rejected:

- Absolute paths.
- Windows drive paths.
- Paths containing `.` or `..` components.
- Empty path components.
- Wildcards and unsupported path characters.

The `.git` directory is excluded by default.

## Loading and Combining Policies

Custom policies extend the built-in policy configuration.

FXSEC loads its built-in profiles automatically:

- `conventions` (the `Config` server configuration root)
- `ox_lib`
- `qbcore`
- `qbox`
- `ox_inventory`
- `qb_inventory` (the `exports['qb-inventory']` item exports)
- `esx`
- `oxmysql`

The bundled files in [`policies/`](../policies) are complete examples of every contract type.

Additional policy documents are merged with these defaults.

Multiple policy documents can be combined. Documents can contribute different sections or additional contracts to an existing framework.

For example, one document can define callbacks while another defines sinks for the same framework.

The merge process validates the combined configuration:

- Identical contracts are accepted without duplication.
- Conflicting callback, sink, player method, or core object definitions are rejected.
- A target cannot have conflicting framework roles.
- Duplicate cooldown entries and excluded directories are rejected.

A policy cannot silently override an existing contract with a different definition.

## Validation and Limits

FXSEC validates policy documents before using them.

The current limits are:

| Configuration        | Maximum entries |
| -------------------- | --------------: |
| Cooldown entries     |             128 |
| Excluded directories |             128 |
| Server configuration roots |       128 |
| Framework contracts  |             256 |

Framework contracts include callbacks, client replies, player lookups, sinks, player methods, core objects, player job and group fields, permission checks, SQL queries, sensitive columns, inventory counts, deferred callbacks, yielding calls, and sensitive state keys. These limits apply to the combined policy, including built-in contracts.

Other validation requirements include:

- Supported policy version.
- Valid resource and framework identifiers.
- Valid dotted API targets.
- Supported callback signatures.
- Supported sink kinds.
- Valid sink-specific properties and argument roles.
- No unknown JSON fields.

Invalid policies produce an error instead of being silently accepted.

Validation cannot tell whether a contract matches the API it describes. When a call that matches a sink contract has fewer arguments than the position the contract reads its recipient, amount, or item from, FXSEC reports a `[contract-mismatch]` note at INFO severity, because it cannot check that call. A call whose last argument is a function call or `...` is not noted, since that argument may expand to the missing values.

## Organizing Policy Files

You can keep all custom policies in a single JSON document or split them across multiple files. FXSEC combines the loaded documents with its built-in profiles, so the choice is purely organizational.

For example, you can use a single file:

```text
policies/
└── custom.json
```

Or split your policies by framework or contract type:

```text
policies/
├── frameworks.json
├── inventory.json
└── cooldowns.json
```

A possible organization would be:

- `frameworks.json`: player lookups and network callbacks.
- `inventory.json`: money and inventory sinks and player methods.
- `cooldowns.json`: resource-specific cooldown contracts.

Each file must be a valid policy document with its own `"version": 2` declaration. You can also define multiple sections in the same document.

The SAST merges the loaded documents into a combined policy configuration. This means you can add new contracts in separate files without having to duplicate your existing configuration.

Choose whichever structure makes your policies easier to maintain.

## Limitations

Custom policies extend the framework knowledge available to FXSEC. They do not extend the analyzer's underlying capabilities.

For example, a policy can declare that a function adds money or registers a network callback, but it cannot define a new taint propagation algorithm or introduce a new authorization model.

The analyzer remains responsible for interpreting the declared contracts and evaluating their use within the supported analysis model.

Policies are JSON data. They are not Lua scripts, plugins, or executable extensions.

## Contributing Framework Profiles

If you maintain a FiveM framework or use a custom framework, you can create a policy describing its supported API contracts.

When preparing a policy:

1. Identify the framework APIs and their actual behavior.
2. Select the corresponding supported contract types.
3. Verify that the declared targets and signatures match the implementation.
4. Test the policy against representative resources.
5. Include both positive and negative cases when evaluating detection behavior.

A useful framework policy should describe verified API contracts, not merely function names that look similar to existing ones.
