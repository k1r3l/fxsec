use std::{
    collections::HashSet,
    fs,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

const POLICY_VERSION: u32 = 2;
const MAX_COOLDOWNS: usize = 128;
const MAX_EXCLUSIONS: usize = 128;
const MAX_FRAMEWORK_CONTRACTS: usize = 256;
const MAX_SERVER_CONFIG_ROOTS: usize = 128;

#[derive(Clone, Debug)]
pub struct Policy {
    scan: ScanPolicy,
    cooldowns: Vec<CooldownSpec>,
    callbacks: Vec<CallbackSpec>,
    player_lookups: Vec<String>,
    sinks: Vec<SinkSpec>,
    player_methods: Vec<PlayerMethodSpec>,
    core_objects: Vec<CoreObjectSpec>,
    player_job_fields: Vec<String>,
    player_group_fields: Vec<String>,
    permission_checks: Vec<PermissionCheckSpec>,
    server_config: Vec<ServerConfigSpec>,
    sql_queries: Vec<SqlQuerySpec>,
    inventory_counts: Vec<InventoryCountSpec>,
    inventory_checks: Vec<InventoryCheckSpec>,
}

impl Default for Policy {
    fn default() -> Self {
        let mut policy = Self {
            scan: ScanPolicy::default(),
            cooldowns: Vec::new(),
            callbacks: Vec::new(),
            player_lookups: Vec::new(),
            sinks: Vec::new(),
            player_methods: Vec::new(),
            core_objects: Vec::new(),
            player_job_fields: Vec::new(),
            player_group_fields: Vec::new(),
            permission_checks: Vec::new(),
            server_config: Vec::new(),
            sql_queries: Vec::new(),
            inventory_counts: Vec::new(),
            inventory_checks: Vec::new(),
        };
        for contents in [
            include_str!("../policies/conventions.json"),
            include_str!("../policies/ox_lib.json"),
            include_str!("../policies/qbcore.json"),
            include_str!("../policies/qbox.json"),
            include_str!("../policies/ox_inventory.json"),
            include_str!("../policies/qb_inventory.json"),
            include_str!("../policies/esx.json"),
            include_str!("../policies/oxmysql.json"),
        ] {
            let builtin = Policy::parse_document(contents).expect("bundled policy must parse");
            policy.merge(builtin).expect("bundled policy must validate");
        }
        policy
    }
}

#[derive(Clone, Debug)]
pub struct ScanPolicy {
    excluded_directories: Vec<PathBuf>,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            excluded_directories: vec![PathBuf::from(".git")],
        }
    }
}

impl ScanPolicy {
    pub fn is_excluded(&self, root: &Path, path: &Path) -> bool {
        path.strip_prefix(root).ok().is_some_and(|relative| {
            self.excluded_directories
                .iter()
                .any(|excluded| relative == excluded)
        })
    }

    pub fn excluded_directories(&self) -> &[PathBuf] {
        &self.excluded_directories
    }
}

/// A global table that holds server-side configuration, such as `Config`.
/// Its values are trusted server data unless the handler rebinds them, and a
/// table below it indexed by a client item can act as a shop catalog. Without
/// `resource`, the root applies to every scanned resource.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfigSpec {
    pub root: String,
    #[serde(default)]
    pub resource: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CooldownSpec {
    pub resource: String,
    pub check: String,
    pub arm: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CallbackSpec {
    pub target: String,
    pub signature: CallbackSignature,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CallbackSignature {
    SourcePayload,
    SourceReplyPayload,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SinkSpec {
    pub target: String,
    pub kind: SinkKind,
    pub arguments: SinkArguments,
    #[serde(default)]
    pub verifies_sale_removal: bool,
}

/// A sensitive method called on a player object returned by a configured
/// player lookup, such as `Player.Functions.AddMoney`. The receiver is the
/// affected player, so `arguments` cannot declare a recipient.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlayerMethodSpec {
    pub method: String,
    pub kind: SinkKind,
    pub arguments: SinkArguments,
    #[serde(default)]
    pub verifies_sale_removal: bool,
}

/// How a resource obtains a framework's shared object. A `factory` is a call
/// that returns it, such as `exports['qb-core']:GetCoreObject()`; an `event`
/// is a local event whose handler passes it synchronously to a callback, as
/// in `TriggerEvent('esx:getSharedObject', function(obj) ESX = obj end)`.
/// A variable bound to the object holds the framework table named by
/// `root`, so `root`-based contracts such as callbacks stay recognized
/// through that variable. Exactly one of `factory` and `event` is set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CoreObjectSpec {
    #[serde(default)]
    pub factory: Option<String>,
    #[serde(default)]
    pub event: Option<String>,
    pub root: String,
}

impl CoreObjectSpec {
    /// The factory target or event name that identifies this contract.
    fn key(&self) -> &str {
        self.factory
            .as_deref()
            .or(self.event.as_deref())
            .unwrap_or_default()
    }
}

/// A framework call that returns true only when a player holds a named
/// permission, with the same contract as the `IsPlayerAceAllowed` native.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PermissionCheckSpec {
    pub target: String,
    pub arguments: PermissionArguments,
}

/// One-based positions of the checked player and the permission name.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PermissionArguments {
    identity: usize,
    permission: usize,
}

impl PermissionArguments {
    /// Zero-based index of the checked player's identity.
    pub fn identity(&self) -> usize {
        self.identity - 1
    }
    /// Zero-based index of the permission name.
    pub fn permission(&self) -> usize {
        self.permission - 1
    }
    fn is_valid(&self) -> bool {
        let range = 1..=MAX_ARGUMENT_POSITION;
        range.contains(&self.identity)
            && range.contains(&self.permission)
            && self.identity != self.permission
    }
}

/// A database call that executes its `query` argument as SQL text, such as
/// `MySQL.query.await(query, parameters)`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SqlQuerySpec {
    pub target: String,
    pub arguments: SqlArguments,
}

/// One-based position of the SQL text argument.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SqlArguments {
    query: usize,
}

impl SqlArguments {
    /// Zero-based index of the SQL text.
    pub fn query(&self) -> usize {
        self.query - 1
    }
}

/// A call that returns how many units of an item a player holds, such as
/// `exports.ox_inventory:GetItemCount(source, 'iron')`. Exactly one of
/// `target` (a function) and `method` (a method on a player object returned
/// by a configured lookup, whose receiver is the player) is set. `field`
/// names the field of the result that holds the count, as in ESX
/// `xPlayer.getInventoryItem('iron').count`; `selector` requires a string
/// literal argument, as in `Search(source, 'count', 'iron')`. With
/// `item_lists`, the item argument may also be a table of item names, and
/// the result is then a table that maps each lowercase name to its count, as
/// in `Search(source, 'count', { 'iron', 'wood' }).iron`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InventoryCountSpec {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    pub arguments: CountArguments,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub selector: Option<CountSelector>,
    #[serde(default)]
    pub item_lists: bool,
}

impl InventoryCountSpec {
    fn key(&self) -> &str {
        self.target
            .as_deref()
            .or(self.method.as_deref())
            .unwrap_or_default()
    }
}

/// One-based positions of the counted player's identity and the item name.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CountArguments {
    #[serde(default)]
    recipient: Option<usize>,
    item: usize,
}

impl CountArguments {
    /// Zero-based index of the counted player's identity.
    pub fn recipient(&self) -> Option<usize> {
        self.recipient.map(|position| position - 1)
    }
    /// Zero-based index of the item name.
    pub fn item(&self) -> usize {
        self.item - 1
    }
}

/// A call that returns a true value only when a player holds at least
/// `amount` units of an item, or one unit when the amount argument is
/// absent, such as `exports['qb-inventory']:HasItem(source, 'iron', 2)`.
/// `target` and `method` work as in [`InventoryCountSpec`].
///
/// Without `item_lists`, only a single item name is modeled: qb-inventory
/// counts matching slots, not names, for a table of items. With
/// `item_lists`, the item argument may also be a table that the check
/// verifies name by name: a list of names, each needing `amount` units, or
/// a map from name to its required count, whose counts a present `amount`
/// replaces, as in Qbox `Player.Functions.HasItem({ iron = 2 })`.
///
/// `lookups` limits a method contract to player objects returned by the
/// listed player lookups, so two frameworks that share a method name can
/// declare different contracts for it. A contract with `lookups` takes
/// precedence over one without for those players.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InventoryCheckSpec {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    pub arguments: CheckArguments,
    #[serde(default)]
    pub item_lists: bool,
    #[serde(default)]
    pub lookups: Vec<String>,
}

impl InventoryCheckSpec {
    fn key(&self) -> &str {
        self.target
            .as_deref()
            .or(self.method.as_deref())
            .unwrap_or_default()
    }
}

/// One-based positions of the checked player's identity, the item name, and
/// the required amount.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CheckArguments {
    #[serde(default)]
    recipient: Option<usize>,
    item: usize,
    #[serde(default)]
    amount: Option<usize>,
}

impl CheckArguments {
    /// Zero-based index of the checked player's identity.
    pub fn recipient(&self) -> Option<usize> {
        self.recipient.map(|position| position - 1)
    }
    /// Zero-based index of the item name.
    pub fn item(&self) -> usize {
        self.item - 1
    }
    /// Zero-based index of the required amount.
    pub fn amount(&self) -> Option<usize> {
        self.amount.map(|position| position - 1)
    }
}

/// A one-based argument position that must hold a fixed string.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CountSelector {
    position: usize,
    pub value: String,
}

impl CountSelector {
    /// Zero-based index of the selector argument.
    pub fn index(&self) -> usize {
        self.position - 1
    }
}

/// One-based Lua argument positions of the values a sink consumes.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SinkArguments {
    recipient: Option<usize>,
    account: Option<usize>,
    amount: Option<usize>,
    item: Option<usize>,
}

const MAX_ARGUMENT_POSITION: usize = 16;

impl SinkArguments {
    /// Zero-based index of the affected player's identity.
    pub fn recipient(&self) -> Option<usize> {
        self.recipient.map(|position| position - 1)
    }
    /// Zero-based index of the account or money type.
    pub fn account(&self) -> Option<usize> {
        self.account.map(|position| position - 1)
    }
    /// Zero-based index of the money amount or item count.
    pub fn amount(&self) -> Option<usize> {
        self.amount.map(|position| position - 1)
    }
    /// Zero-based index of the item name.
    pub fn item(&self) -> Option<usize> {
        self.item.map(|position| position - 1)
    }

    fn validate(&self, kind: SinkKind, allows_recipient: bool) -> Result<(), &'static str> {
        let positions = [self.recipient, self.account, self.amount, self.item]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if positions
            .iter()
            .any(|position| !(1..=MAX_ARGUMENT_POSITION).contains(position))
        {
            return Err("argument positions must be between 1 and 16");
        }
        if positions.iter().collect::<HashSet<_>>().len() != positions.len() {
            return Err("argument positions must be distinct");
        }
        if !allows_recipient && self.recipient.is_some() {
            return Err("player methods act on their receiver and cannot declare a recipient");
        }
        match kind {
            SinkKind::MoneyAdd | SinkKind::MoneyRemove | SinkKind::MoneySet => {
                if self.amount.is_none() {
                    return Err("money sinks must declare an amount argument");
                }
                if self.item.is_some() {
                    return Err("money sinks cannot declare an item argument");
                }
            }
            SinkKind::InventoryAdd | SinkKind::InventoryRemove => {
                if self.item.is_none() {
                    return Err("inventory sinks must declare an item argument");
                }
                if self.account.is_some() {
                    return Err("inventory sinks cannot declare an account argument");
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    MoneyAdd,
    MoneyRemove,
    /// Replaces an account balance with the amount, as ESX `setMoney` does.
    MoneySet,
    InventoryAdd,
    InventoryRemove,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameworkDocument {
    id: String,
    #[serde(default)]
    callbacks: Vec<CallbackSpec>,
    #[serde(default)]
    player_lookups: Vec<String>,
    #[serde(default)]
    sinks: Vec<SinkSpec>,
    #[serde(default)]
    player_methods: Vec<PlayerMethodSpec>,
    #[serde(default)]
    core_objects: Vec<CoreObjectSpec>,
    #[serde(default)]
    player_job_fields: Vec<String>,
    #[serde(default)]
    player_group_fields: Vec<String>,
    #[serde(default)]
    permission_checks: Vec<PermissionCheckSpec>,
    #[serde(default)]
    sql_queries: Vec<SqlQuerySpec>,
    #[serde(default)]
    inventory_counts: Vec<InventoryCountSpec>,
    #[serde(default)]
    inventory_checks: Vec<InventoryCheckSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    version: u32,
    #[serde(default)]
    scan: ScanDocument,
    #[serde(default)]
    cooldowns: Vec<CooldownSpec>,
    #[serde(default)]
    server_config: Vec<ServerConfigSpec>,
    #[serde(default)]
    frameworks: Vec<FrameworkDocument>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanDocument {
    #[serde(default)]
    exclude_directories: Vec<String>,
}

impl Policy {
    pub fn from_arguments(values: &[String]) -> Result<Self> {
        let mut policy = Self::default();
        for value in values {
            let document = if value.trim_start().starts_with('{') {
                Self::parse_document(value)
                    .context("invalid inline policy; check shell quoting or use a JSON file")?
            } else {
                let path = Path::new(value);
                let contents = fs::read_to_string(path)
                    .with_context(|| format!("failed to read policy `{}`", path.display()))?;
                Self::parse_document(&contents)
                    .with_context(|| format!("invalid policy `{}`", path.display()))?
            };
            policy.merge(document)?;
        }
        Ok(policy)
    }

    pub fn parse(contents: &str) -> Result<Self> {
        let mut policy = Self::default();
        policy.merge(Self::parse_document(contents)?)?;
        Ok(policy)
    }

    fn parse_document(contents: &str) -> Result<PolicyDocument> {
        let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
        let document: PolicyDocument =
            serde_json::from_str(contents).context("invalid JSON policy")?;
        if document.version != POLICY_VERSION {
            bail!(
                "unsupported policy version {}; expected {} (migrate cooldown policies to version 2)",
                document.version,
                POLICY_VERSION
            );
        }
        Ok(document)
    }

    fn merge(&mut self, document: PolicyDocument) -> Result<()> {
        if self.cooldowns.len() + document.cooldowns.len() > MAX_COOLDOWNS {
            bail!("policy has more than {MAX_COOLDOWNS} cooldown entries");
        }
        if self.scan.excluded_directories.len() + document.scan.exclude_directories.len()
            > MAX_EXCLUSIONS
        {
            bail!("policy has more than {MAX_EXCLUSIONS} excluded directories");
        }
        let added_contracts = document
            .frameworks
            .iter()
            .map(|framework| {
                framework.callbacks.len()
                    + framework.player_lookups.len()
                    + framework.sinks.len()
                    + framework.player_methods.len()
                    + framework.core_objects.len()
                    + framework.player_job_fields.len()
                    + framework.player_group_fields.len()
                    + framework.permission_checks.len()
                    + framework.sql_queries.len()
                    + framework.inventory_counts.len()
                    + framework.inventory_checks.len()
            })
            .sum::<usize>();
        if self.callbacks.len()
            + self.player_lookups.len()
            + self.sinks.len()
            + self.player_methods.len()
            + self.core_objects.len()
            + self.player_job_fields.len()
            + self.player_group_fields.len()
            + self.permission_checks.len()
            + self.sql_queries.len()
            + self.inventory_counts.len()
            + self.inventory_checks.len()
            + added_contracts
            > MAX_FRAMEWORK_CONTRACTS
        {
            bail!("policy has more than {MAX_FRAMEWORK_CONTRACTS} framework contracts");
        }
        if self.server_config.len() + document.server_config.len() > MAX_SERVER_CONFIG_ROOTS {
            bail!("policy has more than {MAX_SERVER_CONFIG_ROOTS} server configuration roots");
        }
        let mut server_config = self.server_config.clone();
        for spec in document.server_config {
            if !valid_method(&spec.root) || spec.root.contains('.') {
                bail!("invalid server configuration root `{}`", spec.root);
            }
            if spec
                .resource
                .as_deref()
                .is_some_and(|resource| !valid_resource(resource))
            {
                bail!(
                    "invalid resource name for server configuration root `{}`",
                    spec.root
                );
            }
            if !server_config.contains(&spec) {
                server_config.push(spec);
            }
        }
        let mut checks = self
            .cooldowns
            .iter()
            .map(|spec| (spec.resource.as_str(), spec.check.as_str()))
            .collect::<HashSet<_>>();
        let mut arms = self
            .cooldowns
            .iter()
            .map(|spec| (spec.resource.as_str(), spec.arm.as_str()))
            .collect::<HashSet<_>>();
        for spec in &document.cooldowns {
            if !valid_resource(&spec.resource) {
                bail!("invalid resource name `{}`", spec.resource);
            }
            if !valid_target(&spec.check) || !valid_target(&spec.arm) {
                bail!(
                    "invalid cooldown call target for resource `{}`",
                    spec.resource
                );
            }
            if spec.check == spec.arm {
                bail!("cooldown check and arm must differ for `{}`", spec.resource);
            }
            if !checks.insert((&spec.resource, &spec.check))
                || !arms.insert((&spec.resource, &spec.arm))
            {
                bail!("duplicate cooldown target for resource `{}`", spec.resource);
            }
        }
        let mut excluded = self
            .scan
            .excluded_directories
            .iter()
            .cloned()
            .collect::<HashSet<_>>();
        let mut new_exclusions = Vec::new();
        for value in &document.scan.exclude_directories {
            let path = valid_exclusion(value)?;
            if !excluded.insert(path.clone()) {
                bail!("duplicate excluded directory `{value}`");
            }
            new_exclusions.push(path);
        }
        let mut callbacks = self.callbacks.clone();
        let mut player_lookups = self.player_lookups.clone();
        let mut sinks = self.sinks.clone();
        let mut player_methods = self.player_methods.clone();
        let mut core_objects = self.core_objects.clone();
        let mut player_job_fields = self.player_job_fields.clone();
        let mut player_group_fields = self.player_group_fields.clone();
        let mut permission_checks = self.permission_checks.clone();
        let mut sql_queries = self.sql_queries.clone();
        let mut inventory_counts = self.inventory_counts.clone();
        let mut inventory_checks = self.inventory_checks.clone();
        for framework in document.frameworks {
            if !valid_resource(&framework.id) {
                bail!("invalid framework id `{}`", framework.id);
            }
            for callback in framework.callbacks {
                if !valid_target(&callback.target) {
                    bail!("invalid callback target `{}`", callback.target);
                }
                if let Some(previous) = callbacks
                    .iter()
                    .find(|known| known.target == callback.target)
                {
                    if previous != &callback {
                        bail!("conflicting callback contract `{}`", callback.target);
                    }
                } else {
                    callbacks.push(callback);
                }
            }
            for target in framework.player_lookups {
                if !valid_target(&target) {
                    bail!("invalid player lookup target `{target}`");
                }
                if !player_lookups.contains(&target) {
                    player_lookups.push(target);
                }
            }
            for sink in framework.sinks {
                if !valid_target(&sink.target)
                    || (sink.verifies_sale_removal && sink.kind != SinkKind::InventoryRemove)
                {
                    bail!("invalid sink contract `{}`", sink.target);
                }
                if let Err(reason) = sink.arguments.validate(sink.kind, true) {
                    bail!("invalid sink contract `{}`: {reason}", sink.target);
                }
                if let Some(previous) = sinks.iter().find(|known| known.target == sink.target) {
                    if previous != &sink {
                        bail!("conflicting sink contract `{}`", sink.target);
                    }
                } else {
                    sinks.push(sink);
                }
            }
            for method in framework.player_methods {
                if !valid_method(&method.method)
                    || (method.verifies_sale_removal && method.kind != SinkKind::InventoryRemove)
                {
                    bail!("invalid player method contract `{}`", method.method);
                }
                if let Err(reason) = method.arguments.validate(method.kind, false) {
                    bail!(
                        "invalid player method contract `{}`: {reason}",
                        method.method
                    );
                }
                if let Some(previous) = player_methods
                    .iter()
                    .find(|known| known.method == method.method)
                {
                    if previous != &method {
                        bail!("conflicting player method contract `{}`", method.method);
                    }
                } else {
                    player_methods.push(method);
                }
            }
            for core in framework.core_objects {
                let source_is_valid = match (&core.factory, &core.event) {
                    (Some(factory), None) => valid_factory(factory),
                    (None, Some(event)) => valid_event_name(event),
                    _ => false,
                };
                if !source_is_valid || !valid_method(&core.root) || core.root.contains('.') {
                    bail!("invalid core object contract `{}`", core.key());
                }
                if let Some(previous) = core_objects
                    .iter()
                    .find(|known| known.factory == core.factory && known.event == core.event)
                {
                    if previous != &core {
                        bail!("conflicting core object contract `{}`", core.key());
                    }
                } else {
                    core_objects.push(core);
                }
            }
            for field in framework.player_job_fields {
                if !valid_player_field(&field) {
                    bail!("invalid player job field `{field}`");
                }
                if !player_job_fields.contains(&field) {
                    player_job_fields.push(field);
                }
            }
            for field in framework.player_group_fields {
                if !valid_player_field(&field) {
                    bail!("invalid player group field `{field}`");
                }
                if !player_group_fields.contains(&field) {
                    player_group_fields.push(field);
                }
            }
            for check in framework.permission_checks {
                if !valid_target(&check.target) || !check.arguments.is_valid() {
                    bail!("invalid permission check contract `{}`", check.target);
                }
                if let Some(previous) = permission_checks
                    .iter()
                    .find(|known| known.target == check.target)
                {
                    if previous != &check {
                        bail!("conflicting permission check contract `{}`", check.target);
                    }
                } else {
                    permission_checks.push(check);
                }
            }
            for query in framework.sql_queries {
                if !valid_target(&query.target)
                    || !(1..=MAX_ARGUMENT_POSITION).contains(&query.arguments.query)
                {
                    bail!("invalid SQL query contract `{}`", query.target);
                }
                if let Some(previous) = sql_queries
                    .iter()
                    .find(|known| known.target == query.target)
                {
                    if previous != &query {
                        bail!("conflicting SQL query contract `{}`", query.target);
                    }
                } else {
                    sql_queries.push(query);
                }
            }
            for count in framework.inventory_counts {
                let location_is_valid = match (&count.target, &count.method) {
                    (Some(target), None) => valid_target(target),
                    (None, Some(method)) => {
                        valid_method(method) && count.arguments.recipient.is_none()
                    }
                    _ => false,
                };
                let range = 1..=MAX_ARGUMENT_POSITION;
                let mut positions = vec![count.arguments.item];
                positions.extend(count.arguments.recipient);
                positions.extend(count.selector.as_ref().map(|selector| selector.position));
                if !location_is_valid
                    || !positions.iter().all(|position| range.contains(position))
                    || positions.iter().collect::<HashSet<_>>().len() != positions.len()
                    || (count.target.is_some() && count.arguments.recipient.is_none())
                    || count
                        .field
                        .as_deref()
                        .is_some_and(|field| !valid_method(field))
                    || count
                        .selector
                        .as_ref()
                        .is_some_and(|selector| selector.value.is_empty())
                    || (count.item_lists && count.field.is_some())
                {
                    bail!("invalid inventory count contract `{}`", count.key());
                }
                if let Some(previous) = inventory_counts
                    .iter()
                    .find(|known| known.target == count.target && known.method == count.method)
                {
                    if previous != &count {
                        bail!("conflicting inventory count contract `{}`", count.key());
                    }
                } else {
                    inventory_counts.push(count);
                }
            }
            for check in framework.inventory_checks {
                let location_is_valid = match (&check.target, &check.method) {
                    (Some(target), None) => {
                        valid_target(target)
                            && check.arguments.recipient.is_some()
                            && check.lookups.is_empty()
                    }
                    (None, Some(method)) => {
                        valid_method(method) && check.arguments.recipient.is_none()
                    }
                    _ => false,
                };
                let range = 1..=MAX_ARGUMENT_POSITION;
                let mut positions = vec![check.arguments.item];
                positions.extend(check.arguments.recipient);
                positions.extend(check.arguments.amount);
                if !location_is_valid
                    || !positions.iter().all(|position| range.contains(position))
                    || positions.iter().collect::<HashSet<_>>().len() != positions.len()
                    || !check.lookups.iter().all(|lookup| valid_target(lookup))
                    || check.lookups.iter().collect::<HashSet<_>>().len() != check.lookups.len()
                {
                    bail!("invalid inventory check contract `{}`", check.key());
                }
                // Contracts for the same location coexist when they apply to
                // different players: one without `lookups`, and scoped ones
                // whose lookups do not overlap.
                let same_players = |known: &InventoryCheckSpec| {
                    known.lookups.is_empty() == check.lookups.is_empty()
                        && (known.lookups.is_empty()
                            || known
                                .lookups
                                .iter()
                                .any(|lookup| check.lookups.contains(lookup)))
                };
                if let Some(previous) = inventory_checks.iter().find(|known| {
                    known.target == check.target
                        && known.method == check.method
                        && same_players(known)
                }) {
                    if previous != &check {
                        bail!("conflicting inventory check contract `{}`", check.key());
                    }
                } else {
                    inventory_checks.push(check);
                }
            }
        }
        if let Some(lookup) = inventory_checks
            .iter()
            .flat_map(|check| &check.lookups)
            .find(|lookup| !player_lookups.contains(lookup))
        {
            bail!("inventory check lookup `{lookup}` is not a declared player lookup");
        }
        if let Some(field) = player_group_fields
            .iter()
            .find(|field| player_job_fields.contains(field))
        {
            bail!("player field `{field}` cannot be both a job field and a group field");
        }
        let mut targets = HashSet::new();
        for target in callbacks
            .iter()
            .map(|spec| spec.target.as_str())
            .chain(player_lookups.iter().map(String::as_str))
            .chain(sinks.iter().map(|spec| spec.target.as_str()))
            .chain(permission_checks.iter().map(|spec| spec.target.as_str()))
            .chain(sql_queries.iter().map(|spec| spec.target.as_str()))
            .chain(
                inventory_counts
                    .iter()
                    .filter_map(|spec| spec.target.as_deref()),
            )
            .chain(
                inventory_checks
                    .iter()
                    .filter_map(|spec| spec.target.as_deref()),
            )
        {
            if !targets.insert(target) {
                bail!("framework target `{target}` has conflicting roles");
            }
        }
        self.cooldowns.extend(document.cooldowns);
        self.scan.excluded_directories.extend(new_exclusions);
        self.callbacks = callbacks;
        self.player_lookups = player_lookups;
        self.sinks = sinks;
        self.player_methods = player_methods;
        self.core_objects = core_objects;
        self.player_job_fields = player_job_fields;
        self.player_group_fields = player_group_fields;
        self.permission_checks = permission_checks;
        self.server_config = server_config;
        self.sql_queries = sql_queries;
        self.inventory_counts = inventory_counts;
        self.inventory_checks = inventory_checks;
        Ok(())
    }

    pub fn scan(&self) -> &ScanPolicy {
        &self.scan
    }
    pub fn cooldowns(&self) -> &[CooldownSpec] {
        &self.cooldowns
    }
    pub fn callbacks(&self) -> &[CallbackSpec] {
        &self.callbacks
    }
    pub fn core_objects(&self) -> &[CoreObjectSpec] {
        &self.core_objects
    }
    /// Whether `name` is a server configuration root for `resource`.
    pub fn is_server_config_root(&self, name: &str, resource: &str) -> bool {
        self.server_config.iter().any(|spec| {
            spec.root == name
                && spec
                    .resource
                    .as_deref()
                    .is_none_or(|scoped| scoped == resource)
        })
    }
    /// The count contract of a function target.
    pub fn inventory_count(&self, target: &str) -> Option<&InventoryCountSpec> {
        self.inventory_counts
            .iter()
            .find(|known| known.target.as_deref() == Some(target))
    }
    /// Resolves a `receiver.method` count call on a player object, like
    /// `player_method`.
    pub fn inventory_count_method<'t>(
        &self,
        target: &'t str,
    ) -> Option<(&'t str, &InventoryCountSpec)> {
        self.inventory_counts
            .iter()
            .filter_map(|known| {
                let method = known.method.as_deref()?;
                let receiver = target.strip_suffix(method)?.strip_suffix('.')?;
                (!receiver.is_empty()).then_some((receiver, known))
            })
            .max_by_key(|(_, known)| known.key().len())
    }
    /// The check contract of a function target.
    pub fn inventory_check(&self, target: &str) -> Option<&InventoryCheckSpec> {
        self.inventory_checks
            .iter()
            .find(|known| known.target.as_deref() == Some(target))
    }
    /// Resolves a `receiver.method` check call on a player object, like
    /// `player_method`, for a player returned by `lookup`. Among methods of
    /// the same length, a contract scoped to `lookup` wins over an unscoped
    /// one; a contract scoped to other lookups does not apply.
    pub fn inventory_check_method<'t>(
        &self,
        target: &'t str,
        lookup: Option<&str>,
    ) -> Option<(&'t str, &InventoryCheckSpec)> {
        self.inventory_checks
            .iter()
            .filter(|known| {
                known.lookups.is_empty()
                    || lookup
                        .is_some_and(|lookup| known.lookups.iter().any(|known| known == lookup))
            })
            .filter_map(|known| {
                let method = known.method.as_deref()?;
                let receiver = target.strip_suffix(method)?.strip_suffix('.')?;
                (!receiver.is_empty()).then_some((receiver, known))
            })
            .max_by_key(|(_, known)| (known.key().len(), !known.lookups.is_empty()))
    }
    pub fn sql_query(&self, target: &str) -> Option<&SqlQuerySpec> {
        self.sql_queries.iter().find(|known| known.target == target)
    }
    pub fn permission_check(&self, target: &str) -> Option<&PermissionCheckSpec> {
        self.permission_checks
            .iter()
            .find(|known| known.target == target)
    }
    /// Field paths below a player object that hold the player's job name.
    /// A segment ending in `()` is a getter called without arguments.
    pub fn player_job_fields(&self) -> &[String] {
        &self.player_job_fields
    }
    /// Field paths below a player object that hold the player's permission
    /// group, such as ESX `getGroup()`. A segment ending in `()` is a getter
    /// called without arguments.
    pub fn player_group_fields(&self) -> &[String] {
        &self.player_group_fields
    }
    pub fn is_player_lookup(&self, target: &str) -> bool {
        self.player_lookups.iter().any(|known| known == target)
    }
    pub fn sink(&self, target: &str) -> Option<&SinkSpec> {
        self.sinks.iter().find(|known| known.target == target)
    }
    /// Resolves a `receiver.method` call target, where the method is the
    /// longest configured path that ends the target and the receiver is the
    /// non-empty path before it.
    pub fn player_method<'t>(&self, target: &'t str) -> Option<(&'t str, &PlayerMethodSpec)> {
        self.player_methods
            .iter()
            .filter_map(|known| {
                let receiver = target.strip_suffix(&known.method)?.strip_suffix('.')?;
                (!receiver.is_empty()).then_some((receiver, known))
            })
            .max_by_key(|(_, known)| known.method.len())
    }
}

/// A dotted call target whose segments after the first may contain `-`,
/// as resource names in `exports['qb-core']` do.
/// A local event name such as `esx:getSharedObject`: printable ASCII
/// without spaces or quotes.
fn valid_event_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'\''))
}

fn valid_factory(value: &str) -> bool {
    let mut parts = value.split('.');
    parts
        .next()
        .is_some_and(|first| valid_method(first) && !first.is_empty())
        && value.contains('.')
        && parts.all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
}

fn valid_method(value: &str) -> bool {
    value.split('.').all(|part| {
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// A dotted path below a player object whose segments are names, each
/// optionally followed by `()` for a getter called without arguments, as in
/// `getJob().name`.
fn valid_player_field(value: &str) -> bool {
    value
        .split('.')
        .all(|part| valid_method(part.strip_suffix("()").unwrap_or(part)))
}

fn valid_exclusion(value: &str) -> Result<PathBuf> {
    if value.is_empty()
        || value
            .chars()
            .any(|character| matches!(character, '\\' | ':' | '*' | '?'))
    {
        bail!("invalid excluded directory `{value}`; use a relative path with forward slashes");
    }
    let path = PathBuf::from(value);
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
        || value.split('/').any(str::is_empty)
    {
        bail!("invalid excluded directory `{value}`; use a relative path without `.` or `..`");
    }
    Ok(path)
}

fn valid_resource(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// A dotted call target. The resource segment of an export target may
/// contain `-`, as in `exports.qb-inventory.RemoveItem`.
fn valid_target(value: &str) -> bool {
    let resource = value
        .strip_prefix("exports.")
        .and_then(|rest| rest.split('.').next());
    value.split('.').enumerate().all(|(index, part)| {
        if index == 1 && resource.is_some() {
            return !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
        }
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }) && value.contains('.')
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::Policy;

    static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn one_document_and_split_documents_have_the_same_result() {
        let combined = Policy::parse(r#"{"version":2,"scan":{"exclude_directories":["vendor/cache"]},"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}],"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#).unwrap();
        let split = Policy::from_arguments(&[
            r#"{"version":2,"scan":{"exclude_directories":["vendor/cache"]}}"#.into(),
            r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}]}"#.into(),
            r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#.into(),
        ]).unwrap();
        assert_eq!(combined.cooldowns().len(), split.cooldowns().len());
        assert_eq!(combined.callbacks(), split.callbacks());
        assert_eq!(
            combined.scan().excluded_directories(),
            split.scan().excluded_directories()
        );
    }

    #[test]
    fn rejects_old_versions_conflicts_and_unsafe_paths() {
        for json in [
            r#"{"version":1,"cooldowns":[]}"#,
            r#"{"version":2,"scan":{"exclude_directories":["../target"]}}"#,
            r#"{"version":2,"scan":{"exclude_directories":["C:/target"]}}"#,
            r#"{"version":2,"scan":{"exclude_directories":["*/target"]}}"#,
            r#"{"version":2,"extra":true}"#,
        ] {
            assert!(Policy::parse(json).is_err(), "accepted {json}");
        }
        let duplicate = r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#;
        assert!(Policy::from_arguments(&[duplicate.into(), duplicate.into()]).is_err());
    }

    #[test]
    fn loads_a_policy_file_and_inline_json_together() {
        let file = std::env::temp_dir().join(format!(
            "fxsec-policy-{}-{}.json",
            std::process::id(),
            NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(
            &file,
            "\u{feff}{\"version\":2,\"scan\":{\"exclude_directories\":[\"vendor/cache\"]}}",
        )
        .expect("write policy");
        let policy = Policy::from_arguments(&[
            file.to_string_lossy().into_owned(),
            r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#.into(),
        ]);
        fs::remove_file(&file).expect("remove policy");
        let policy = policy.expect("load and merge policies");
        assert_eq!(policy.cooldowns().len(), 1);
        assert_eq!(policy.scan().excluded_directories().len(), 2);
    }

    #[test]
    fn combines_framework_sections_and_rejects_conflicting_contracts() {
        let callbacks = r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}]}"#;
        let sinks = r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.GiveItem","kind":"inventory_add","arguments":{"recipient":1,"item":2,"amount":3}}]}]}"#;
        let combined = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}],"sinks":[{"target":"MyCore.GiveItem","kind":"inventory_add","arguments":{"recipient":1,"item":2,"amount":3}}]}]}"#).unwrap();
        let split = Policy::from_arguments(&[callbacks.into(), sinks.into()]).unwrap();
        assert_eq!(combined.callbacks(), split.callbacks());
        assert_eq!(
            combined.sink("MyCore.GiveItem"),
            split.sink("MyCore.GiveItem")
        );

        let conflicting = r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_reply_payload"}]}]}"#;
        assert!(Policy::from_arguments(&[callbacks.into(), conflicting.into()]).is_err());
        let wrong_sale = r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.GiveItem","kind":"inventory_add","arguments":{"recipient":1,"item":2,"amount":3},"verifies_sale_removal":true}]}]}"#;
        assert!(Policy::parse(wrong_sale).is_err());
        let conflicting_role = r#"{"version":2,"frameworks":[{"id":"mi_core","player_lookups":["MyCore.RegisterCallback"]}]}"#;
        assert!(Policy::from_arguments(&[callbacks.into(), conflicting_role.into()]).is_err());
    }

    #[test]
    fn validates_declared_sink_argument_roles() {
        let accepted = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"recipient":1,"account":2,"amount":3}}],"player_methods":[{"method":"Functions.Give","kind":"inventory_add","arguments":{"item":1,"amount":2}}]}]}"#).unwrap();
        let sink = accepted.sink("MyCore.Pay").unwrap();
        assert_eq!(sink.arguments.recipient(), Some(0));
        assert_eq!(sink.arguments.account(), Some(1));
        assert_eq!(sink.arguments.amount(), Some(2));
        assert_eq!(sink.arguments.item(), None);

        for json in [
            // `arguments` is required.
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add"}]}]}"#,
            // Money needs an amount and cannot take an item.
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"recipient":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":1,"item":2}}]}]}"#,
            // Inventory needs an item and cannot take an account.
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Give","kind":"inventory_add","arguments":{"amount":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Give","kind":"inventory_add","arguments":{"item":1,"account":2}}]}]}"#,
            // Positions are one-based, bounded, and distinct.
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":0}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":17}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"recipient":1,"amount":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":1,"extra":2}}]}]}"#,
            // Player methods act on their receiver.
            r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"recipient":1,"amount":2}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"Functions..Pay","kind":"money_add","arguments":{"amount":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"Functions.Give","kind":"inventory_add","arguments":{"item":1},"verifies_sale_removal":true}]}]}"#,
        ] {
            assert!(Policy::parse(json).is_err(), "accepted {json}");
        }

        let first = r#"{"version":2,"frameworks":[{"id":"a","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"account":1,"amount":2}}]}]}"#;
        let same = r#"{"version":2,"frameworks":[{"id":"b","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"account":1,"amount":2}}]}]}"#;
        let moved = r#"{"version":2,"frameworks":[{"id":"b","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"amount":1}}]}]}"#;
        assert!(Policy::from_arguments(&[first.into(), same.into()]).is_ok());
        assert!(Policy::from_arguments(&[first.into(), moved.into()]).is_err());
    }

    #[test]
    fn export_targets_accept_dashed_resource_names_only() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"exports.my-res.Give","kind":"inventory_add","arguments":{"recipient":1,"item":2}}]}]}"#).unwrap();
        assert!(policy.sink("exports.my-res.Give").is_some());
        assert!(
            Policy::default()
                .sink("exports.qb-inventory.RemoveItem")
                .is_some()
        );
        for invalid in [
            r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"MyCore.my-res.Give","kind":"inventory_add","arguments":{"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"exports.my-res.Gi-ve","kind":"inventory_add","arguments":{"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"exports..Give","kind":"inventory_add","arguments":{"item":1}}]}]}"#,
        ] {
            assert!(Policy::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn validates_inventory_count_contracts() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2}},{"method":"bag.get","arguments":{"item":1},"field":"amount"}]}]}"#).unwrap();
        assert!(policy.inventory_count("Bag.Count").is_some());
        let (receiver, spec) = policy.inventory_count_method("player.bag.get").unwrap();
        assert_eq!(receiver, "player");
        assert_eq!(spec.field.as_deref(), Some("amount"));
        assert!(
            Policy::default()
                .inventory_count("exports.ox_inventory.Search")
                .is_some()
        );
        for invalid in [
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"arguments":{"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"method":"get","arguments":{"recipient":1,"item":2}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2},"selector":{"position":2,"value":"count"}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","method":"get","arguments":{"recipient":1,"item":2}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"exports.ox_inventory.GetItemCount","arguments":{"recipient":2,"item":1}}]}]}"#,
        ] {
            assert!(Policy::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn validates_inventory_check_contracts() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2,"amount":3}},{"method":"bag.has","arguments":{"item":1}}]}]}"#).unwrap();
        assert!(policy.inventory_check("Bag.Has").is_some());
        let (receiver, spec) = policy
            .inventory_check_method("player.bag.has", None)
            .unwrap();
        assert_eq!(receiver, "player");
        assert_eq!(spec.arguments.amount(), None);
        assert!(
            Policy::default()
                .inventory_check("exports.qb-inventory.HasItem")
                .is_some()
        );
        for invalid in [
            r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"arguments":{"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"method":"has","arguments":{"recipient":1,"item":2}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2,"amount":2}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2,"amount":17}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"exports.qb-inventory.HasItem","arguments":{"recipient":2,"item":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2}}],"inventory_checks":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"method":"get","arguments":{"item":1},"field":"count","item_lists":true}]}]}"#,
        ] {
            assert!(Policy::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn scopes_inventory_check_methods_to_player_lookups() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[
            {"id":"a","player_lookups":["A.Get"],"inventory_checks":[{"method":"Functions.Has","arguments":{"item":1,"amount":2}}]},
            {"id":"b","player_lookups":["B.Get"],"inventory_checks":[{"method":"Functions.Has","arguments":{"item":1,"amount":2},"item_lists":true,"lookups":["B.Get"]}]}
        ]}"#).unwrap();
        let scoped = |lookup| {
            policy
                .inventory_check_method("player.Functions.Has", lookup)
                .map(|(_, spec)| spec.item_lists)
        };
        assert_eq!(scoped(Some("B.Get")), Some(true));
        assert_eq!(scoped(Some("A.Get")), Some(false));
        assert_eq!(scoped(None), Some(false));

        let only_scoped = Policy::parse(r#"{"version":2,"frameworks":[{"id":"b","player_lookups":["B.Get"],"inventory_checks":[{"method":"Functions.Has","arguments":{"item":1},"lookups":["B.Get"]}]}]}"#).unwrap();
        assert!(
            only_scoped
                .inventory_check_method("player.Functions.Has", Some("A.Get"))
                .is_none()
        );
        assert!(
            Policy::default()
                .inventory_check_method(
                    "player.Functions.HasItem",
                    Some("exports.qbx_core.GetPlayer")
                )
                .is_some_and(|(_, spec)| spec.item_lists)
        );
        assert!(
            Policy::default()
                .inventory_check_method(
                    "player.Functions.HasItem",
                    Some("QBCore.Functions.GetPlayer")
                )
                .is_some_and(|(_, spec)| !spec.item_lists)
        );

        for invalid in [
            // A scope must name a declared player lookup.
            r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"method":"has","arguments":{"item":1},"lookups":["X.Get"]}]}]}"#,
            // Function targets cannot be scoped.
            r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["X.Get"],"inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2},"lookups":["X.Get"]}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["X.Get"],"inventory_checks":[{"method":"has","arguments":{"item":1},"lookups":["X.Get","X.Get"]}]}]}"#,
            // Overlapping scopes with different contracts conflict.
            r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["X.Get","Y.Get"],"inventory_checks":[{"method":"has","arguments":{"item":1},"lookups":["X.Get"]},{"method":"has","arguments":{"item":1},"item_lists":true,"lookups":["X.Get","Y.Get"]}]}]}"#,
        ] {
            assert!(Policy::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn validates_core_object_sources() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"my:getObject","root":"MyCore"},{"factory":"exports.my.Get","root":"MyCore"}]}]}"#).unwrap();
        assert!(
            policy
                .core_objects()
                .iter()
                .any(|core| core.event.as_deref() == Some("my:getObject"))
        );
        assert!(
            Policy::default()
                .core_objects()
                .iter()
                .any(|core| core.event.as_deref() == Some("esx:getSharedObject"))
        );
        for invalid in [
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"root":"MyCore"}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"my:get","factory":"exports.my.Get","root":"MyCore"}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"","root":"MyCore"}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"my get","root":"MyCore"}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"esx:getSharedObject","root":"Other"}]}]}"#,
        ] {
            assert!(Policy::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn validates_player_job_and_group_fields() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["data.job.name","getJob().name"],"player_group_fields":["getGroup()","perm.level"]}]}"#).unwrap();
        assert!(
            policy
                .player_job_fields()
                .contains(&"getJob().name".to_owned())
        );
        assert!(
            policy
                .player_group_fields()
                .contains(&"getGroup()".to_owned())
        );
        assert!(
            Policy::default()
                .player_group_fields()
                .contains(&"getGroup()".to_owned())
        );
        for invalid in [
            r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["getJob(1).name"]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["getJob.().name"]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","player_group_fields":["()"]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","player_group_fields":["get:Group()"]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["rank"],"player_group_fields":["rank"]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","player_group_fields":["job.name"]}]}"#,
        ] {
            assert!(Policy::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn accepts_money_set_contracts() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","player_methods":[{"method":"wallet.set","kind":"money_set","arguments":{"account":1,"amount":2}}]}]}"#).unwrap();
        let (_, method) = policy.player_method("player.wallet.set").unwrap();
        assert_eq!(method.kind, super::SinkKind::MoneySet);
        assert!(Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","player_methods":[{"method":"wallet.set","kind":"money_set","arguments":{"item":1}}]}]}"#).is_err());
    }

    #[test]
    fn validates_permission_check_contracts() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":2,"permission":1}}]}]}"#).unwrap();
        let check = policy.permission_check("MyCore.HasPermission").unwrap();
        assert_eq!(
            (check.arguments.identity(), check.arguments.permission()),
            (1, 0)
        );
        assert!(
            Policy::default()
                .permission_check("QBCore.Functions.HasPermission")
                .is_some()
        );
        for json in [
            r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":1,"permission":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":0,"permission":1}}]}]}"#,
            r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"HasPermission","arguments":{"identity":1,"permission":2}}]}]}"#,
            // A permission check cannot also be a player lookup.
            r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["MyCore.Check"],"permission_checks":[{"target":"MyCore.Check","arguments":{"identity":1,"permission":2}}]}]}"#,
        ] {
            assert!(Policy::parse(json).is_err(), "accepted {json}");
        }
    }

    #[test]
    fn resolves_player_methods_by_their_longest_suffix() {
        let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"pay","kind":"money_add","arguments":{"amount":1}},{"method":"wallet.pay","kind":"money_remove","arguments":{"amount":1}}]}]}"#).unwrap();
        let (receiver, method) = policy.player_method("player.wallet.pay").unwrap();
        assert_eq!((receiver, method.method.as_str()), ("player", "wallet.pay"));
        let (receiver, method) = policy.player_method("player.pay").unwrap();
        assert_eq!((receiver, method.method.as_str()), ("player", "pay"));
        assert!(policy.player_method("pay").is_none());
        assert!(policy.player_method("player.repay").is_none());
        assert!(
            Policy::default()
                .player_method("Player.Functions.AddMoney")
                .is_some()
        );
    }

    #[test]
    fn bundled_profile_can_be_loaded_explicitly_without_changing_contracts() {
        let default = Policy::default();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/policies/qbox.json");
        let repeated = Policy::from_arguments(&[path.to_owned()]).expect("bundled profile file");
        assert_eq!(
            default.sink("exports.qbx_core.AddMoney"),
            repeated.sink("exports.qbx_core.AddMoney")
        );
        assert!(repeated.is_player_lookup("exports.qbx_core.GetPlayer"));
    }
}
