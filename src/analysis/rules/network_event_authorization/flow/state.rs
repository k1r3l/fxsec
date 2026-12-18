//! The facts tracked for values and the state proven on the current path.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ValueFact {
    ClientControlled,
    /// A player object returned by a configured lookup for a
    /// client-selected identity. It is client-controlled data whose
    /// framework methods still act on a real player.
    ClientPlayer,
    TrustedSource,
    ServerDerived,
    ServerConfigured,
    ServerTimer,
    ServerPlayer,
    ServerCoordinates,
    Bounded,
    Unknown,
}

impl ValueFact {
    pub(super) fn join(self, other: Self) -> Self {
        use ValueFact::*;
        match (self, other) {
            (ClientPlayer, ClientPlayer) => ClientPlayer,
            (ClientControlled | ClientPlayer, _) | (_, ClientControlled | ClientPlayer) => {
                ClientControlled
            }
            (Unknown, _) | (_, Unknown) => Unknown,
            (Bounded, _) | (_, Bounded) => Bounded,
            (ServerConfigured, ServerConfigured) => ServerConfigured,
            (ServerTimer, ServerTimer) => ServerTimer,
            (ServerPlayer, ServerPlayer) => ServerPlayer,
            (ServerCoordinates, ServerCoordinates) => ServerCoordinates,
            (ServerPlayer | ServerCoordinates | ServerTimer, _)
            | (_, ServerPlayer | ServerCoordinates | ServerTimer) => ServerDerived,
            (ServerConfigured, _) | (_, ServerConfigured) => ServerDerived,
            (ServerDerived, _) | (_, ServerDerived) => ServerDerived,
            _ => TrustedSource,
        }
    }

    pub(super) fn is_client_controlled(self) -> bool {
        matches!(self, Self::ClientControlled | Self::ClientPlayer)
    }

    /// Client-controlled, including values the server only range-checked.
    pub(super) fn is_client_influenced(self) -> bool {
        self.is_client_controlled() || self == Self::Bounded
    }

    pub(super) fn is_bounded_client_value(self) -> bool {
        self == Self::Bounded
    }
}

/// What the current path through a handler has proven. Branches are
/// analyzed on copies, which are joined where the paths meet.
#[derive(Clone, Default)]
pub(super) struct Guards {
    pub(super) authorization: bool,
    pub(super) ace_privilege: bool,
    pub(super) distance: bool,
    pub(super) cooldown_table: Option<String>,
    pub(super) cooldown_written_table: Option<String>,
    pub(super) client_controlled: bool,
    /// Client keys a guard condition checked against a server list, and no
    /// other client data; see `FlowVisitor::client_guard_for`.
    pub(super) listed_keys: Vec<String>,
    /// Locals bound to the distance between the triggering player and a
    /// server position, as `dist` after `local dist = #(coords - zone)`.
    pub(super) distance_locals: HashSet<String>,
    /// Locals holding an entity the triggering client was checked to own,
    /// as `entity` after `if NetworkGetEntityOwner(entity) ~= source then
    /// return end`, or to stand by, as after `if #(GetEntityCoords(entity) -
    /// GetEntityCoords(GetPlayerPed(source))) > 5.0 then return end`.
    pub(super) owned_entities: HashSet<String>,
    /// Locals holding an entity whose type or model a check limited, as
    /// `entity` after `if GetEntityType(entity) ~= 2 then return end`: the
    /// kind of entity is the server's choice, but not which one.
    pub(super) kind_checked_entities: HashSet<String>,
    /// Locals bound to the position of a client-chosen entity, or to its
    /// distance from the triggering player, by name.
    pub(super) entity_locals: HashMap<String, EntityLocal>,
    /// Where the handler may first have yielded, as Wait or an await do, as
    /// a line and column in the code being analyzed; `Some((0, 0))` for code
    /// that runs only after a yield, such as a deferred callback. Another
    /// event may change the global `source` while the handler waits.
    pub(super) yielded_at: Option<(usize, usize)>,
    /// The name bound to the triggering client's player object.
    pub(super) source_player: Option<SourcePlayer>,
    /// Names bound to a part of a server-side player object on the path
    /// to a configured job or group field, such as `job` after
    /// `local job = xPlayer.getJob()`.
    pub(super) player_views: HashMap<String, PlayerView>,
    pub(super) payment: PaymentState,
    /// A cross-event table the path checked holds an entry for the
    /// triggering player, as `ActiveJobs` after `if not ActiveJobs[src]
    /// then return end`; see `cross_event`.
    pub(super) state_token: Option<String>,
    /// The checked table, once the path cleared that entry with no yield
    /// since the check.
    pub(super) state_consumed: Option<String>,
    /// Locals bound to the triggering player's entry of a cross-event
    /// table, as `job` after `local job = ActiveJobs[src]`, by name.
    pub(super) state_entry_locals: HashMap<String, String>,
    /// Rewards paid after an entry was checked and before it was cleared,
    /// by their index in `SharedState`; each is credited only if the path
    /// clears the entry before it ends, yields or raises an error.
    pub(super) state_awaiting: std::collections::BTreeSet<usize>,
    /// Locals bound to a state bag, as `state` after `local state =
    /// Player(src).state`, by name.
    pub(super) state_bag_locals: HashMap<String, super::state_bags::StateBagLocal>,
    /// Client values a check proved to be numbers, as `amount` after `if
    /// type(amount) ~= 'number' then return end`, so that a later range
    /// check bounds them.
    pub(super) number_locals: HashSet<String>,
}

/// What the current path has proven about payment for a grant: a catalog
/// price and its validation, a checked payment or sale, and item counts.
#[derive(Clone, Default)]
pub(super) struct PaymentState {
    /// A local bound to a catalog price, and the item local that indexes it.
    pub(super) catalog_price: Option<(String, String)>,
    /// A catalog price local, and its item, after a check that the price
    /// exists.
    pub(super) validated_price: Option<(String, String)>,
    /// The catalog item that a checked payment paid for.
    pub(super) paid_item: Option<String>,
    /// Whether a checked fixed payment or exchange pays for one fixed grant.
    pub(super) paid_fixed_item: bool,
    /// The price local of a catalog item that a checked removal sold.
    pub(super) sold_price: Option<String>,
    /// Lower bounds on how many units of a server-fixed item the
    /// triggering client holds, proven by a count check, keyed by item.
    pub(super) counted_items: HashMap<String, f64>,
    /// Names, and static paths below a name bound to a table of counts,
    /// bound to an inventory read.
    pub(super) count_locals: HashMap<String, CountLocal>,
}

/// What a local says about a client-chosen entity local.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum EntityLocal {
    /// The entity's position, as `GetEntityCoords(entity)`.
    Coords(String),
    /// The distance between the entity and the triggering player.
    Distance(String),
}

/// A name bound to the triggering client's player object, and the player
/// lookup that returned it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SourcePlayer {
    pub(super) name: String,
    pub(super) lookup: String,
}

/// What a name bound to an inventory read holds.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum CountLocal {
    /// How many units of the item with this key the client holds.
    Count(String),
    /// A value that is true only when the client holds at least the given
    /// number of units of every item with these keys.
    Holds(Vec<(String, f64)>),
}

/// A value read from a player object: the player's name and the accessor
/// path below it, in the syntax of `player_job_fields`, such as `getJob()`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PlayerView {
    pub(super) player: String,
    pub(super) path: String,
}

impl Guards {
    /// The name bound to the triggering client's player object.
    pub(super) fn source_player_name(&self) -> Option<&str> {
        self.source_player
            .as_ref()
            .map(|player| player.name.as_str())
    }

    pub(super) fn reward_is_protected(&self) -> bool {
        self.ace_privilege
            || ((self.authorization || self.distance)
                && self.cooldown_table.is_some()
                && self.cooldown_table == self.cooldown_written_table)
    }

    /// The table whose entry the path checked and then consumed.
    pub(super) fn state_credit(&self) -> Option<&str> {
        self.state_consumed
            .as_deref()
            .filter(|table| self.state_token.as_deref() == Some(*table))
    }

    pub(super) fn join(&self, other: &Self) -> Self {
        Self {
            authorization: self.authorization && other.authorization,
            ace_privilege: self.ace_privilege && other.ace_privilege,
            distance: self.distance && other.distance,
            cooldown_table: same_option(&self.cooldown_table, &other.cooldown_table),
            cooldown_written_table: same_option(
                &self.cooldown_written_table,
                &other.cooldown_written_table,
            ),
            client_controlled: self.client_controlled && other.client_controlled,
            distance_locals: self
                .distance_locals
                .intersection(&other.distance_locals)
                .cloned()
                .collect(),
            owned_entities: self
                .owned_entities
                .intersection(&other.owned_entities)
                .cloned()
                .collect(),
            kind_checked_entities: self
                .kind_checked_entities
                .intersection(&other.kind_checked_entities)
                .cloned()
                .collect(),
            entity_locals: self
                .entity_locals
                .iter()
                .filter(|(name, local)| other.entity_locals.get(*name) == Some(*local))
                .map(|(name, local)| (name.clone(), local.clone()))
                .collect(),
            // A path that may have yielded makes `source` stale after the
            // paths meet.
            yielded_at: match (self.yielded_at, other.yielded_at) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (yielded, None) | (None, yielded) => yielded,
            },
            listed_keys: self
                .listed_keys
                .iter()
                .filter(|key| other.listed_keys.contains(key))
                .cloned()
                .collect(),
            source_player: same_option(&self.source_player, &other.source_player),
            player_views: self
                .player_views
                .iter()
                .filter(|(name, view)| other.player_views.get(*name) == Some(*view))
                .map(|(name, view)| (name.clone(), view.clone()))
                .collect(),
            payment: self.payment.join(&other.payment),
            state_token: same_option(&self.state_token, &other.state_token),
            state_consumed: same_option(&self.state_consumed, &other.state_consumed),
            state_entry_locals: self
                .state_entry_locals
                .iter()
                .filter(|(name, table)| other.state_entry_locals.get(*name) == Some(*table))
                .map(|(name, table)| (name.clone(), table.clone()))
                .collect(),
            state_awaiting: self
                .state_awaiting
                .union(&other.state_awaiting)
                .copied()
                .collect(),
            number_locals: self
                .number_locals
                .intersection(&other.number_locals)
                .cloned()
                .collect(),
            state_bag_locals: self
                .state_bag_locals
                .iter()
                .filter(|(name, local)| other.state_bag_locals.get(*name) == Some(*local))
                .map(|(name, local)| (name.clone(), *local))
                .collect(),
        }
    }
}

impl PaymentState {
    fn join(&self, other: &Self) -> Self {
        Self {
            catalog_price: same_option(&self.catalog_price, &other.catalog_price),
            validated_price: same_option(&self.validated_price, &other.validated_price),
            paid_item: same_option(&self.paid_item, &other.paid_item),
            paid_fixed_item: self.paid_fixed_item && other.paid_fixed_item,
            sold_price: same_option(&self.sold_price, &other.sold_price),
            counted_items: self
                .counted_items
                .iter()
                .filter_map(|(item, bound)| {
                    other
                        .counted_items
                        .get(item)
                        .map(|other| (item.clone(), bound.min(*other)))
                })
                .collect(),
            count_locals: self
                .count_locals
                .iter()
                .filter(|(name, item)| other.count_locals.get(*name) == Some(*item))
                .map(|(name, item)| (name.clone(), item.clone()))
                .collect(),
        }
    }
}

fn same_option<T: Clone + PartialEq>(left: &Option<T>, right: &Option<T>) -> Option<T> {
    (left == right).then(|| left.clone()).flatten()
}

pub(super) fn join_branch_facts(
    outcomes: &[(HashMap<String, ValueFact>, Guards)],
) -> HashMap<String, ValueFact> {
    let names = outcomes
        .iter()
        .flat_map(|(facts, _)| facts.keys().cloned())
        .collect::<HashSet<_>>();
    names
        .into_iter()
        .map(|name| {
            let fact = outcomes
                .iter()
                .map(|(facts, _)| facts.get(&name).copied().unwrap_or(ValueFact::Unknown))
                .reduce(ValueFact::join)
                .unwrap_or(ValueFact::Unknown);
            (name, fact)
        })
        .collect()
}
