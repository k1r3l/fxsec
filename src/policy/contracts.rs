//! The contracts a policy declares, and the checks each one must pass
//! before it joins a policy.

use std::{collections::HashSet, num::NonZeroUsize};

use anyhow::{Result, anyhow, bail};
use serde::Deserialize;

use super::names::{valid_event_name, valid_factory, valid_method, valid_resource, valid_target};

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

/// A server call that asks a client for a reply, such as
/// `lib.callback.await(name, playerId)`. Its result is client data, and so
/// are the parameters of the function passed at `callback`, which receives
/// the reply.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientReplySpec {
    pub target: String,
    #[serde(default)]
    pub callback: Option<ArgPosition>,
}

/// A call that runs the function passed at one-based position `callback`
/// later, after the calling code has moved on, as ESX's
/// `ESX.SetTimeout(ms, cb)` does.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeferredCallbackSpec {
    pub target: String,
    pub callback: ArgPosition,
}

/// A function that returns its `value` argument limited to the range
/// between `lower` and `upper`, in either order, as ox_lib's
/// `lib.math.clamp(value, lower, upper)` does.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClampSpec {
    pub target: String,
    pub arguments: ClampArguments,
}

/// One-based positions of a clamp's value and bounds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClampArguments {
    value: ArgPosition,
    lower: ArgPosition,
    upper: ArgPosition,
}

impl ClampArguments {
    /// Zero-based index of the clamped value.
    pub fn value(&self) -> usize {
        self.value.index()
    }
    /// Zero-based index of the lower bound.
    pub fn lower(&self) -> usize {
        self.lower.index()
    }
    /// Zero-based index of the upper bound.
    pub fn upper(&self) -> usize {
        self.upper.index()
    }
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
#[serde(try_from = "RawCoreObjectSpec")]
pub struct CoreObjectSpec {
    pub source: CoreObjectSource,
    pub root: String,
}

/// How a core object is obtained: from a factory call or a local event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreObjectSource {
    Factory(String),
    Event(String),
}

impl CoreObjectSource {
    /// The factory target, for a factory source.
    pub fn factory(&self) -> Option<&str> {
        match self {
            Self::Factory(factory) => Some(factory),
            Self::Event(_) => None,
        }
    }

    /// The event name, for an event source.
    pub fn event(&self) -> Option<&str> {
        match self {
            Self::Event(event) => Some(event),
            Self::Factory(_) => None,
        }
    }

    /// The factory target or event name.
    fn key(&self) -> &str {
        match self {
            Self::Factory(key) | Self::Event(key) => key,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCoreObjectSpec {
    #[serde(default)]
    factory: Option<String>,
    #[serde(default)]
    event: Option<String>,
    root: String,
}

impl TryFrom<RawCoreObjectSpec> for CoreObjectSpec {
    type Error = &'static str;

    fn try_from(raw: RawCoreObjectSpec) -> Result<Self, Self::Error> {
        let source = match (raw.factory, raw.event) {
            (Some(factory), None) => CoreObjectSource::Factory(factory),
            (None, Some(event)) => CoreObjectSource::Event(event),
            _ => return Err("a core object declares exactly one of `factory` and `event`"),
        };
        Ok(Self {
            source,
            root: raw.root,
        })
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
    identity: ArgPosition,
    permission: ArgPosition,
}

impl PermissionArguments {
    /// Zero-based index of the checked player's identity.
    pub fn identity(&self) -> usize {
        self.identity.index()
    }
    /// Zero-based index of the permission name.
    pub fn permission(&self) -> usize {
        self.permission.index()
    }
    pub(super) fn is_valid(&self) -> bool {
        self.identity.is_supported()
            && self.permission.is_supported()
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

/// One-based positions of the SQL text argument and, optionally, of the
/// table of values bound to its placeholders.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SqlArguments {
    query: ArgPosition,
    #[serde(default)]
    parameters: Option<ArgPosition>,
}

impl SqlArguments {
    /// Zero-based index of the SQL text.
    pub fn query(&self) -> usize {
        self.query.index()
    }

    /// Zero-based index of the bound values, when declared.
    pub fn parameters(&self) -> Option<usize> {
        self.parameters.map(ArgPosition::index)
    }
}

/// A database call that runs several statements in one transaction, as
/// oxmysql's `MySQL.transaction(queries, parameters, cb)`. Each entry of
/// the `queries` table is SQL text, which uses the shared `parameters`, a
/// pair `{ sql, params }`, or a table `{ query = sql, parameters = params }`
/// (or `values = params`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SqlTransactionSpec {
    pub target: String,
    pub arguments: SqlTransactionArguments,
}

/// One-based positions of a transaction's statements and, optionally, of
/// the parameters they share.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SqlTransactionArguments {
    queries: ArgPosition,
    #[serde(default)]
    parameters: Option<ArgPosition>,
}

impl SqlTransactionArguments {
    /// Zero-based index of the table of statements.
    pub fn queries(&self) -> usize {
        self.queries.index()
    }

    /// Zero-based index of the shared parameters, when declared.
    pub fn parameters(&self) -> Option<usize> {
        self.parameters.map(ArgPosition::index)
    }
}

/// Columns of a database table that hold money, items, jobs, groups or
/// similar player state, which a client must not choose directly, and the
/// columns that name the player a row belongs to, which a client must not
/// choose when a statement changes those columns.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SensitiveColumnsSpec {
    pub table: String,
    pub columns: Vec<String>,
    #[serde(default)]
    pub owner_columns: Vec<String>,
}

/// Where an inventory contract's call is found: a function `target`, whose
/// arguments name the player, or a `method` on a player object returned by a
/// configured player lookup, whose receiver is the player.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallSite {
    Target(String),
    Method(String),
}

impl CallSite {
    fn new(target: Option<String>, method: Option<String>) -> Result<Self, &'static str> {
        match (target, method) {
            (Some(target), None) => Ok(Self::Target(target)),
            (None, Some(method)) => Ok(Self::Method(method)),
            _ => Err("an inventory contract declares exactly one of `target` and `method`"),
        }
    }

    /// The function target, for a function contract.
    pub fn target(&self) -> Option<&str> {
        match self {
            Self::Target(target) => Some(target),
            Self::Method(_) => None,
        }
    }

    /// The method path, for a player method contract.
    pub fn method(&self) -> Option<&str> {
        match self {
            Self::Method(method) => Some(method),
            Self::Target(_) => None,
        }
    }

    /// The function target or method path.
    pub fn key(&self) -> &str {
        match self {
            Self::Target(key) | Self::Method(key) => key,
        }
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
#[serde(try_from = "RawInventoryCountSpec")]
pub struct InventoryCountSpec {
    pub site: CallSite,
    pub arguments: CountArguments,
    pub field: Option<String>,
    pub selector: Option<CountSelector>,
    pub item_lists: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInventoryCountSpec {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    method: Option<String>,
    arguments: CountArguments,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    selector: Option<CountSelector>,
    #[serde(default)]
    item_lists: bool,
}

impl TryFrom<RawInventoryCountSpec> for InventoryCountSpec {
    type Error = &'static str;

    fn try_from(raw: RawInventoryCountSpec) -> Result<Self, Self::Error> {
        Ok(Self {
            site: CallSite::new(raw.target, raw.method)?,
            arguments: raw.arguments,
            field: raw.field,
            selector: raw.selector,
            item_lists: raw.item_lists,
        })
    }
}

/// The highest argument position a contract may declare.
const MAX_ARGUMENT_POSITION: usize = 16;

/// A one-based Lua argument position, as policies declare it. Zero is
/// rejected when the policy is read.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(transparent)]
pub struct ArgPosition(NonZeroUsize);

impl ArgPosition {
    /// Zero-based index into a call's argument list.
    pub fn index(self) -> usize {
        self.0.get() - 1
    }

    /// Whether the position is within the supported range.
    fn is_supported(self) -> bool {
        self.0.get() <= MAX_ARGUMENT_POSITION
    }
}

/// One-based positions of the counted player's identity and the item name.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CountArguments {
    #[serde(default)]
    recipient: Option<ArgPosition>,
    item: ArgPosition,
}

impl CountArguments {
    /// Zero-based index of the counted player's identity.
    pub fn recipient(&self) -> Option<usize> {
        self.recipient.map(ArgPosition::index)
    }
    /// Zero-based index of the item name.
    pub fn item(&self) -> usize {
        self.item.index()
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
#[serde(try_from = "RawInventoryCheckSpec")]
pub struct InventoryCheckSpec {
    pub site: CallSite,
    pub arguments: CheckArguments,
    pub item_lists: bool,
    pub lookups: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInventoryCheckSpec {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    method: Option<String>,
    arguments: CheckArguments,
    #[serde(default)]
    item_lists: bool,
    #[serde(default)]
    lookups: Vec<String>,
}

impl TryFrom<RawInventoryCheckSpec> for InventoryCheckSpec {
    type Error = &'static str;

    fn try_from(raw: RawInventoryCheckSpec) -> Result<Self, Self::Error> {
        Ok(Self {
            site: CallSite::new(raw.target, raw.method)?,
            arguments: raw.arguments,
            item_lists: raw.item_lists,
            lookups: raw.lookups,
        })
    }
}

/// One-based positions of the checked player's identity, the item name, and
/// the required amount.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CheckArguments {
    #[serde(default)]
    recipient: Option<ArgPosition>,
    item: ArgPosition,
    #[serde(default)]
    amount: Option<ArgPosition>,
}

impl CheckArguments {
    /// Zero-based index of the checked player's identity.
    pub fn recipient(&self) -> Option<usize> {
        self.recipient.map(ArgPosition::index)
    }
    /// Zero-based index of the item name.
    pub fn item(&self) -> usize {
        self.item.index()
    }
    /// Zero-based index of the required amount.
    pub fn amount(&self) -> Option<usize> {
        self.amount.map(ArgPosition::index)
    }
}

/// A one-based argument position that must hold a fixed string.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CountSelector {
    position: ArgPosition,
    pub value: String,
}

impl CountSelector {
    /// Zero-based index of the selector argument.
    pub fn index(&self) -> usize {
        self.position.index()
    }
}

/// One-based Lua argument positions of the values a sink consumes.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SinkArguments {
    recipient: Option<ArgPosition>,
    account: Option<ArgPosition>,
    amount: Option<ArgPosition>,
    item: Option<ArgPosition>,
}

impl SinkArguments {
    /// Zero-based index of the affected player's identity.
    pub fn recipient(&self) -> Option<usize> {
        self.recipient.map(ArgPosition::index)
    }
    /// Zero-based index of the account or money type.
    pub fn account(&self) -> Option<usize> {
        self.account.map(ArgPosition::index)
    }
    /// Zero-based index of the money amount or item count.
    pub fn amount(&self) -> Option<usize> {
        self.amount.map(ArgPosition::index)
    }
    /// Zero-based index of the item name.
    pub fn item(&self) -> Option<usize> {
        self.item.map(ArgPosition::index)
    }

    pub(super) fn validate(
        &self,
        kind: SinkKind,
        allows_recipient: bool,
    ) -> Result<(), &'static str> {
        let positions = [self.recipient, self.account, self.amount, self.item]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if positions.iter().any(|position| !position.is_supported()) {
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

/// A framework contract that a policy keeps at most once per slot: an
/// identical redeclaration is accepted, a different one is a conflict.
pub(super) trait Contract: PartialEq {
    /// The contract kind, as error messages name it.
    const KIND: &'static str;
    /// The target, method or event that identifies the contract.
    fn key(&self) -> &str;
    /// Rejects a contract whose names or argument positions are invalid.
    fn validate(&self) -> Result<()>;
    /// Whether two contracts describe the same call, so only one of them
    /// may be kept.
    fn same_slot(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

/// Validates `contract` and adds it to `known` unless an identical
/// contract is already there.
pub(super) fn insert_contract<T: Contract>(known: &mut Vec<T>, contract: T) -> Result<()> {
    contract.validate()?;
    match known.iter().find(|previous| previous.same_slot(&contract)) {
        Some(previous) if previous != &contract => {
            bail!("conflicting {} contract `{}`", T::KIND, contract.key())
        }
        Some(_) => Ok(()),
        None => {
            known.push(contract);
            Ok(())
        }
    }
}

impl Contract for ClampSpec {
    const KIND: &'static str = "clamp";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        let ClampArguments {
            value,
            lower,
            upper,
        } = self.arguments;
        if !valid_target(&self.target)
            || ![value, lower, upper]
                .iter()
                .all(|position| position.is_supported())
            || value == lower
            || value == upper
            || lower == upper
        {
            bail!("invalid clamp contract `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for ClientReplySpec {
    const KIND: &'static str = "client reply";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target)
            || self
                .callback
                .is_some_and(|position| !position.is_supported())
        {
            bail!("invalid client reply contract `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for DeferredCallbackSpec {
    const KIND: &'static str = "deferred callback";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target) || !self.callback.is_supported() {
            bail!("invalid deferred callback contract `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for CallbackSpec {
    const KIND: &'static str = "callback";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target) {
            bail!("invalid callback target `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for SinkSpec {
    const KIND: &'static str = "sink";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target)
            || (self.verifies_sale_removal && self.kind != SinkKind::InventoryRemove)
        {
            bail!("invalid sink contract `{}`", self.target);
        }
        self.arguments
            .validate(self.kind, true)
            .map_err(|reason| anyhow!("invalid sink contract `{}`: {reason}", self.target))
    }
}

impl Contract for PlayerMethodSpec {
    const KIND: &'static str = "player method";
    fn key(&self) -> &str {
        &self.method
    }
    fn validate(&self) -> Result<()> {
        if !valid_method(&self.method)
            || (self.verifies_sale_removal && self.kind != SinkKind::InventoryRemove)
        {
            bail!("invalid player method contract `{}`", self.method);
        }
        self.arguments
            .validate(self.kind, false)
            .map_err(|reason| anyhow!("invalid player method contract `{}`: {reason}", self.method))
    }
}

impl Contract for CoreObjectSpec {
    const KIND: &'static str = "core object";
    fn key(&self) -> &str {
        self.source.key()
    }
    fn validate(&self) -> Result<()> {
        let source_is_valid = match &self.source {
            CoreObjectSource::Factory(factory) => valid_factory(factory),
            CoreObjectSource::Event(event) => valid_event_name(event),
        };
        if !source_is_valid || !valid_method(&self.root) || self.root.contains('.') {
            bail!("invalid core object contract `{}`", self.key());
        }
        Ok(())
    }
    fn same_slot(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Contract for PermissionCheckSpec {
    const KIND: &'static str = "permission check";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target) || !self.arguments.is_valid() {
            bail!("invalid permission check contract `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for SqlTransactionSpec {
    const KIND: &'static str = "SQL transaction";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target)
            || !self.arguments.queries.is_supported()
            || self.arguments.parameters.is_some_and(|parameters| {
                !parameters.is_supported() || parameters == self.arguments.queries
            })
        {
            bail!("invalid SQL transaction contract `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for SensitiveColumnsSpec {
    const KIND: &'static str = "sensitive columns";
    fn key(&self) -> &str {
        &self.table
    }
    fn validate(&self) -> Result<()> {
        let identifier = |name: &str| {
            name.bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        };
        let mut seen = HashSet::new();
        let mut owners = HashSet::new();
        if !identifier(&self.table)
            || self.columns.is_empty()
            || !self
                .columns
                .iter()
                .all(|column| identifier(column) && seen.insert(column.to_ascii_lowercase()))
            || !self
                .owner_columns
                .iter()
                .all(|column| identifier(column) && owners.insert(column.to_ascii_lowercase()))
        {
            bail!("invalid sensitive columns for table `{}`", self.table);
        }
        Ok(())
    }
    /// Profiles may each name columns of a shared table, such as `players`.
    fn same_slot(&self, other: &Self) -> bool {
        self == other
    }
}

impl Contract for SqlQuerySpec {
    const KIND: &'static str = "SQL query";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target)
            || !self.arguments.query.is_supported()
            || self.arguments.parameters.is_some_and(|parameters| {
                !parameters.is_supported() || parameters == self.arguments.query
            })
        {
            bail!("invalid SQL query contract `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for InventoryCountSpec {
    const KIND: &'static str = "inventory count";
    fn key(&self) -> &str {
        self.site.key()
    }
    fn validate(&self) -> Result<()> {
        let location_is_valid = match &self.site {
            CallSite::Target(target) => valid_target(target) && self.arguments.recipient.is_some(),
            CallSite::Method(method) => valid_method(method) && self.arguments.recipient.is_none(),
        };
        let mut positions = vec![self.arguments.item];
        positions.extend(self.arguments.recipient);
        positions.extend(self.selector.as_ref().map(|selector| selector.position));
        if !location_is_valid
            || !positions.iter().all(|position| position.is_supported())
            || positions.iter().collect::<HashSet<_>>().len() != positions.len()
            || self
                .field
                .as_deref()
                .is_some_and(|field| !valid_method(field))
            || self
                .selector
                .as_ref()
                .is_some_and(|selector| selector.value.is_empty())
            || (self.item_lists && self.field.is_some())
        {
            bail!("invalid inventory count contract `{}`", self.key());
        }
        Ok(())
    }
    fn same_slot(&self, other: &Self) -> bool {
        self.site == other.site
    }
}

impl Contract for InventoryCheckSpec {
    const KIND: &'static str = "inventory check";
    fn key(&self) -> &str {
        self.site.key()
    }
    fn validate(&self) -> Result<()> {
        let location_is_valid = match &self.site {
            CallSite::Target(target) => {
                valid_target(target)
                    && self.arguments.recipient.is_some()
                    && self.lookups.is_empty()
            }
            CallSite::Method(method) => valid_method(method) && self.arguments.recipient.is_none(),
        };
        let mut positions = vec![self.arguments.item];
        positions.extend(self.arguments.recipient);
        positions.extend(self.arguments.amount);
        if !location_is_valid
            || !positions.iter().all(|position| position.is_supported())
            || positions.iter().collect::<HashSet<_>>().len() != positions.len()
            || !self.lookups.iter().all(|lookup| valid_target(lookup))
            || self.lookups.iter().collect::<HashSet<_>>().len() != self.lookups.len()
        {
            bail!("invalid inventory check contract `{}`", self.key());
        }
        Ok(())
    }
    /// Contracts for the same call coexist when they apply to different
    /// players: one without `lookups`, and scoped ones whose lookups do not
    /// overlap.
    fn same_slot(&self, other: &Self) -> bool {
        self.site == other.site
            && self.lookups.is_empty() == other.lookups.is_empty()
            && (self.lookups.is_empty()
                || self
                    .lookups
                    .iter()
                    .any(|lookup| other.lookups.contains(lookup)))
    }
}

impl ServerConfigSpec {
    pub(super) fn validate(&self) -> Result<()> {
        if !valid_method(&self.root) || self.root.contains('.') {
            bail!("invalid server configuration root `{}`", self.root);
        }
        if self
            .resource
            .as_deref()
            .is_some_and(|resource| !valid_resource(resource))
        {
            bail!(
                "invalid resource name for server configuration root `{}`",
                self.root
            );
        }
        Ok(())
    }
}

impl CooldownSpec {
    pub(super) fn validate(&self) -> Result<()> {
        if !valid_resource(&self.resource) {
            bail!("invalid resource name `{}`", self.resource);
        }
        if !valid_target(&self.check) || !valid_target(&self.arm) {
            bail!(
                "invalid cooldown call target for resource `{}`",
                self.resource
            );
        }
        if self.check == self.arm {
            bail!("cooldown check and arm must differ for `{}`", self.resource);
        }
        Ok(())
    }
}
