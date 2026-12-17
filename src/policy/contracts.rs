//! The contracts a policy declares, and the checks each one must pass
//! before it joins a policy.

use std::collections::HashSet;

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
    pub(super) fn key(&self) -> &str {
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
    pub(super) fn is_valid(&self) -> bool {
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
    pub(super) fn key(&self) -> &str {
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
    pub(super) fn key(&self) -> &str {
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

pub(super) const MAX_ARGUMENT_POSITION: usize = 16;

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

    pub(super) fn validate(
        &self,
        kind: SinkKind,
        allows_recipient: bool,
    ) -> Result<(), &'static str> {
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
        CoreObjectSpec::key(self)
    }
    fn validate(&self) -> Result<()> {
        let source_is_valid = match (&self.factory, &self.event) {
            (Some(factory), None) => valid_factory(factory),
            (None, Some(event)) => valid_event_name(event),
            _ => false,
        };
        if !source_is_valid || !valid_method(&self.root) || self.root.contains('.') {
            bail!(
                "invalid core object contract `{}`",
                CoreObjectSpec::key(self)
            );
        }
        Ok(())
    }
    fn same_slot(&self, other: &Self) -> bool {
        self.factory == other.factory && self.event == other.event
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

impl Contract for SqlQuerySpec {
    const KIND: &'static str = "SQL query";
    fn key(&self) -> &str {
        &self.target
    }
    fn validate(&self) -> Result<()> {
        if !valid_target(&self.target)
            || !(1..=MAX_ARGUMENT_POSITION).contains(&self.arguments.query)
        {
            bail!("invalid SQL query contract `{}`", self.target);
        }
        Ok(())
    }
}

impl Contract for InventoryCountSpec {
    const KIND: &'static str = "inventory count";
    fn key(&self) -> &str {
        InventoryCountSpec::key(self)
    }
    fn validate(&self) -> Result<()> {
        let location_is_valid = match (&self.target, &self.method) {
            (Some(target), None) => valid_target(target),
            (None, Some(method)) => valid_method(method) && self.arguments.recipient.is_none(),
            _ => false,
        };
        let range = 1..=MAX_ARGUMENT_POSITION;
        let mut positions = vec![self.arguments.item];
        positions.extend(self.arguments.recipient);
        positions.extend(self.selector.as_ref().map(|selector| selector.position));
        if !location_is_valid
            || !positions.iter().all(|position| range.contains(position))
            || positions.iter().collect::<HashSet<_>>().len() != positions.len()
            || (self.target.is_some() && self.arguments.recipient.is_none())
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
            bail!(
                "invalid inventory count contract `{}`",
                InventoryCountSpec::key(self)
            );
        }
        Ok(())
    }
    fn same_slot(&self, other: &Self) -> bool {
        self.target == other.target && self.method == other.method
    }
}

impl Contract for InventoryCheckSpec {
    const KIND: &'static str = "inventory check";
    fn key(&self) -> &str {
        InventoryCheckSpec::key(self)
    }
    fn validate(&self) -> Result<()> {
        let location_is_valid = match (&self.target, &self.method) {
            (Some(target), None) => {
                valid_target(target)
                    && self.arguments.recipient.is_some()
                    && self.lookups.is_empty()
            }
            (None, Some(method)) => valid_method(method) && self.arguments.recipient.is_none(),
            _ => false,
        };
        let range = 1..=MAX_ARGUMENT_POSITION;
        let mut positions = vec![self.arguments.item];
        positions.extend(self.arguments.recipient);
        positions.extend(self.arguments.amount);
        if !location_is_valid
            || !positions.iter().all(|position| range.contains(position))
            || positions.iter().collect::<HashSet<_>>().len() != positions.len()
            || !self.lookups.iter().all(|lookup| valid_target(lookup))
            || self.lookups.iter().collect::<HashSet<_>>().len() != self.lookups.len()
        {
            bail!(
                "invalid inventory check contract `{}`",
                InventoryCheckSpec::key(self)
            );
        }
        Ok(())
    }
    /// Contracts for the same location coexist when they apply to different
    /// players: one without `lookups`, and scoped ones whose lookups do not
    /// overlap.
    fn same_slot(&self, other: &Self) -> bool {
        self.target == other.target
            && self.method == other.method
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
