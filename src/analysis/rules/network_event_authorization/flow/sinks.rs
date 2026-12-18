//! Sinks: calls that move money or items, run SQL, commands or HTTP
//! requests, or write files, and the findings reported when client data or
//! an unguarded grant reaches them.

use full_moon::{
    ast::{BinOp, Expression, FunctionCall, UnOp, Var},
    node::Node,
};

use crate::analysis::{Finding, Location, Severity};
use crate::policy::{SinkArguments, SinkKind};

use super::super::RULE_ID;
use super::{
    FlowVisitor, ValueFact,
    syntax::{call_or_method_arguments, call_or_method_target, policy_call_target, static_number},
};

/// What a FiveM server native changes.
#[derive(Clone, Copy, PartialEq)]
enum NativeEffect {
    /// Gives a ped weapons or ammunition.
    Weapon,
    /// Sets a ped's health or armour.
    PedState,
    /// Moves, freezes, locks or deletes an entity.
    Entity,
    /// Creates an entity from a model.
    Spawn,
    /// Moves a player to another routing bucket.
    PlayerBucket,
}

/// A server native and the zero-based positions of the ped, entity or
/// player it changes and of the values it applies.
struct NativeSink {
    name: &'static str,
    effect: NativeEffect,
    target: Option<usize>,
    values: &'static [usize],
}

const NATIVE_SINKS: &[NativeSink] = &[
    NativeSink {
        name: "GiveWeaponToPed",
        effect: NativeEffect::Weapon,
        target: Some(0),
        values: &[1, 2],
    },
    NativeSink {
        name: "GiveWeaponComponentToPed",
        effect: NativeEffect::Weapon,
        target: Some(0),
        values: &[1, 2],
    },
    NativeSink {
        name: "AddAmmoToPed",
        effect: NativeEffect::Weapon,
        target: Some(0),
        values: &[1, 2],
    },
    NativeSink {
        name: "SetPedAmmo",
        effect: NativeEffect::Weapon,
        target: Some(0),
        values: &[1, 2],
    },
    NativeSink {
        name: "SetPedArmour",
        effect: NativeEffect::PedState,
        target: Some(0),
        values: &[1],
    },
    NativeSink {
        name: "SetEntityHealth",
        effect: NativeEffect::PedState,
        target: Some(0),
        values: &[1],
    },
    NativeSink {
        name: "DeleteEntity",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "SetEntityCoords",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "SetEntityRotation",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "SetEntityHeading",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "SetEntityVelocity",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "FreezeEntityPosition",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "SetEntityRoutingBucket",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "SetVehicleDoorsLocked",
        effect: NativeEffect::Entity,
        target: Some(0),
        values: &[],
    },
    NativeSink {
        name: "CreateVehicle",
        effect: NativeEffect::Spawn,
        target: None,
        values: &[0],
    },
    NativeSink {
        name: "CreateVehicleServerSetter",
        effect: NativeEffect::Spawn,
        target: None,
        values: &[0],
    },
    NativeSink {
        name: "CreatePed",
        effect: NativeEffect::Spawn,
        target: None,
        values: &[1],
    },
    NativeSink {
        name: "CreateObject",
        effect: NativeEffect::Spawn,
        target: None,
        values: &[0],
    },
    NativeSink {
        name: "CreateObjectNoOffset",
        effect: NativeEffect::Spawn,
        target: None,
        values: &[0],
    },
    NativeSink {
        name: "SetPlayerRoutingBucket",
        effect: NativeEffect::PlayerBucket,
        target: Some(0),
        values: &[1],
    },
];

const PRIVILEGED_REVIEW: &str = "A verified ACE or permission check guards this path; review manually that the permission is reserved for trusted staff and that this client input is intended.";

/// The player affected by a recognized money or inventory operation.
pub(super) enum Recipient<'a> {
    /// A declared argument holds the player's identity.
    Argument(&'a Expression),
    /// The operation is a method on a player object held by this name.
    Receiver(String),
    /// The contract does not identify the affected player.
    Unspecified,
}

/// A call matched against a framework sink contract, with its declared
/// argument roles resolved to the call's expressions.
pub(super) struct SinkCall<'a> {
    pub(super) kind: SinkKind,
    pub(super) verifies_sale_removal: bool,
    pub(super) recipient: Recipient<'a>,
    pub(super) account: Option<&'a Expression>,
    pub(super) amount: Option<&'a Expression>,
    pub(super) item: Option<&'a Expression>,
    /// A role the contract reads from an argument position the call does
    /// not reach, with that zero-based position.
    pub(super) missing_role: Option<(&'static str, usize)>,
}

impl<'a> SinkCall<'a> {
    fn new(
        kind: SinkKind,
        verifies_sale_removal: bool,
        roles: &SinkArguments,
        arguments: &[&'a Expression],
        receiver: Option<&str>,
    ) -> Self {
        let argument = |index: Option<usize>| index.and_then(|index| arguments.get(index).copied());
        // A last argument that is a call or `...` may expand to any number
        // of values, so the call's arity is unknown.
        let open_ended = arguments.last().is_some_and(|last| {
            matches!(last, Expression::FunctionCall(_))
                || matches!(last, Expression::Symbol(token) if token.token().to_string() == "...")
        });
        let missing_role = [
            (
                "recipient",
                roles.recipient().filter(|_| receiver.is_none()),
            ),
            ("amount", roles.amount()),
            ("item", roles.item()),
        ]
        .into_iter()
        .find_map(|(role, index)| {
            index
                .filter(|index| !open_ended && *index >= arguments.len())
                .map(|index| (role, index))
        });
        let recipient = match (receiver, argument(roles.recipient())) {
            (Some(receiver), _) => Recipient::Receiver(receiver.to_owned()),
            (None, Some(expression)) => Recipient::Argument(expression),
            (None, None) => Recipient::Unspecified,
        };
        Self {
            kind,
            verifies_sale_removal,
            recipient,
            account: argument(roles.account()),
            amount: argument(roles.amount()),
            item: argument(roles.item()),
            missing_role,
        }
    }
}

impl FlowVisitor<'_> {
    pub(super) fn report(
        &mut self,
        call: &impl Node,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        let finding = self.finding(call, severity, category, detail);
        self.findings.push(finding);
    }

    pub(super) fn finding(
        &self,
        node: &impl Node,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) -> Finding {
        let position = node.start_position().unwrap_or_default();
        Finding {
            rule_id: RULE_ID,
            severity,
            message: format!("[{category}] {detail}"),
            location: Location {
                path: self.path.to_path_buf(),
                line: position.line(),
                column: position.character(),
                end_line: None,
                end_column: None,
            },
        }
    }

    pub(super) fn report_client_argument(
        &mut self,
        call: &FunctionCall,
        arguments: &[&Expression],
        index: usize,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        self.report_client_value(
            call,
            arguments.get(index).copied(),
            severity,
            category,
            detail,
        );
    }

    fn report_client_value(
        &mut self,
        call: &FunctionCall,
        value: Option<&Expression>,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        if value.is_some_and(|value| self.fact(value).is_client_controlled()) {
            self.report(call, severity, category, detail);
        }
    }

    /// Reports a client-controlled value or identity reaching a money or
    /// inventory operation. Behind a verified ACE or permission check the
    /// operation is usually an intended administrative tool, but FXSEC cannot
    /// tell whether the permission is reserved for trusted staff, so the
    /// finding is kept at Low severity and asks for manual review.
    pub(super) fn report_asset(
        &mut self,
        call: &impl Node,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        if self.guards.ace_privilege {
            self.report(
                call,
                Severity::Low,
                category,
                &format!("{detail} {PRIVILEGED_REVIEW}"),
            );
        } else {
            self.report(call, severity, category, detail);
        }
    }

    fn report_client_asset_value(
        &mut self,
        call: &FunctionCall,
        value: Option<&Expression>,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        if value.is_some_and(|value| self.fact(value).is_client_controlled()) {
            self.report_asset(call, severity, category, detail);
        }
    }

    /// Matches a call against the configured target sinks and player methods.
    /// A method is recognized on a local receiver only when that receiver
    /// holds a player returned by a configured lookup.
    pub(super) fn resolve_sink<'c>(&self, call: &'c FunctionCall) -> Option<SinkCall<'c>> {
        let target = self.canonical_target(sink_target(call)?);
        if self.is_definitely_rebound_target(&target) {
            return None;
        }
        let arguments = call_or_method_arguments(call);
        if let Some(sink) = self.policy.sink(&target) {
            if self.is_shadowed_root(&target) {
                return None;
            }
            return Some(SinkCall::new(
                sink.kind,
                sink.verifies_sale_removal,
                &sink.arguments,
                &arguments,
                None,
            ));
        }
        let (receiver, method) = self.policy.player_method(&target)?;
        if !self.is_player_receiver(receiver) {
            return None;
        }
        Some(SinkCall::new(
            method.kind,
            method.verifies_sale_removal,
            &method.arguments,
            &arguments,
            Some(receiver),
        ))
    }

    /// Whether a name holds a player object returned by a configured lookup,
    /// for the triggering client or for a client-selected identity.
    pub(super) fn is_player_receiver(&self, name: &str) -> bool {
        matches!(
            self.facts.get(name),
            Some(ValueFact::ServerPlayer | ValueFact::ClientPlayer)
        )
    }

    /// Whether the affected player is the client that triggered the event.
    pub(super) fn recipient_is_source(&self, recipient: &Recipient) -> bool {
        match recipient {
            Recipient::Argument(expression) => self.fact(expression) == ValueFact::TrustedSource,
            Recipient::Receiver(name) => self.guards.source_player_name() == Some(name.as_str()),
            Recipient::Unspecified => false,
        }
    }

    /// Whether the client chose the affected player.
    pub(super) fn recipient_is_client_controlled(&self, recipient: &Recipient) -> bool {
        match recipient {
            Recipient::Argument(expression) => self.fact(expression).is_client_controlled(),
            Recipient::Receiver(name) => self
                .facts
                .get(name)
                .is_some_and(|fact| fact.is_client_controlled()),
            Recipient::Unspecified => false,
        }
    }

    pub(super) fn inspect_sink(&mut self, call: &FunctionCall) {
        let Some(target) = sink_target(call).map(|target| self.canonical_target(target)) else {
            return;
        };
        if let Some(sink) = self.resolve_sink(call) {
            if let Some((role, index)) = sink.missing_role {
                self.report(
                    call,
                    Severity::Info,
                    "contract-mismatch",
                    &format!(
                        "`{target}` is called with {} argument(s), but its policy contract reads the {role} from argument {}; FXSEC cannot check this call. Check the contract's argument positions.",
                        call_or_method_arguments(call).len(),
                        index + 1
                    ),
                );
            }
            match sink.kind {
                SinkKind::MoneyAdd | SinkKind::MoneyRemove | SinkKind::MoneySet => {
                    self.inspect_money_sink(call, &sink)
                }
                SinkKind::InventoryAdd | SinkKind::InventoryRemove => {
                    self.inspect_inventory_sink(call, &sink)
                }
            }
            return;
        }
        if self.is_shadowed_root(&target) || self.is_definitely_rebound_target(&target) {
            return;
        }
        if matches!(target.as_str(), "Wait" | "Citizen.Wait") {
            // Other code may change the inventory while the handler waits.
            self.guards.payment.counted_items.clear();
            self.guards.payment.count_locals.clear();
            return;
        }
        let arguments = call_or_method_arguments(call);

        if target == "DropPlayer" && !self.guards.authorization {
            let client_guard = self.client_guard_for(&[arguments.first().copied()]);
            let severity = if client_guard
                || arguments
                    .first()
                    .is_some_and(|argument| self.fact(argument).is_client_controlled())
            {
                Severity::High
            } else {
                Severity::Medium
            };
            let category = if client_guard {
                "guard-on-client-data"
            } else {
                "missing-authorization"
            };
            self.report(
                call,
                severity,
                category,
                "Sensitive player moderation operation lacks a server-side authorization guard.",
            );
            return;
        }

        // `-1` sends a client event to every player. Client data relayed
        // that way reaches every client that renders it, as a chat line or
        // in NUI, so it is noted for review.
        let payload_start = match target.as_str() {
            "TriggerClientEvent" => Some(2),
            "TriggerLatentClientEvent" => Some(3),
            _ => None,
        };
        if let Some(payload_start) = payload_start
            && arguments
                .get(1)
                .and_then(|recipient| static_number(recipient))
                == Some(-1.0)
            && arguments
                .iter()
                .skip(payload_start)
                .any(|argument| self.fact(argument).is_client_influenced())
        {
            self.report(
                call,
                Severity::Info,
                "client-broadcast",
                "Client data is sent to every player. Check that receiving clients escape it before they display it, as in chat or NUI, and that the event cannot be used to spam.",
            );
        }

        if let Some((resource, export)) = target
            .strip_prefix("exports.")
            .and_then(|rest| rest.split_once('.'))
            && !self.policy.describes_export_resource(resource)
            && !self.local_names.contains("exports")
            && arguments
                .iter()
                .any(|argument| self.fact(argument).is_client_influenced())
        {
            self.report(
                call,
                Severity::Info,
                "unmodeled-export",
                &format!(
                    "Client data reaches `exports.{resource}:{export}`, and no policy describes the exports of `{resource}`; FXSEC cannot tell whether this call changes money, items, or permissions. Describe it in a policy if it does."
                ),
            );
            return;
        }

        if let Some(query) = self.policy.sql_query(&target) {
            self.report_client_argument(
                call,
                &arguments,
                query.arguments.query(),
                Severity::Critical,
                "sqli",
                "Client-controlled value is interpolated into an SQL query.",
            );
            self.inspect_sql_write(call, query, &arguments);
            return;
        }
        if let Some(transaction) = self.policy.sql_transaction(&target) {
            self.inspect_sql_transaction(call, transaction, &arguments);
            return;
        }

        if let Some(native) = NATIVE_SINKS
            .iter()
            .find(|native| native.name == target)
            .filter(|_| !self.local_names.contains(&target))
        {
            self.inspect_native_sink(call, native, &arguments);
            return;
        }

        match target.as_str() {
            "ExecuteCommand" => self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::Critical,
                "client-controlled-command",
                "Client-controlled command reaches server command execution.",
            ),
            "PerformHttpRequest" => self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::High,
                "client-controlled-url",
                "Client-controlled URL reaches a server HTTP request.",
            ),
            "SaveResourceFile" => {
                self.report_client_argument(
                    call,
                    &arguments,
                    1,
                    Severity::Critical,
                    "client-controlled-file-path",
                    "Client-controlled file path reaches a server file write.",
                );
                self.report_client_argument(
                    call,
                    &arguments,
                    2,
                    Severity::Critical,
                    "client-controlled-file-path",
                    "Client-controlled content reaches a server file write.",
                );
            }
            _ => self.note_unresolved_call(call, &target, &arguments),
        }
    }

    /// Reports a server native that applies client data, or changes a ped,
    /// entity or player the client chose. An entity the client was checked
    /// to own may be changed. Behind a verified ACE check the finding is an
    /// admin tool to review, kept at Low severity.
    fn inspect_native_sink(
        &mut self,
        call: &FunctionCall,
        native: &NativeSink,
        arguments: &[&Expression],
    ) {
        let name = native.name;
        let target = native
            .target
            .and_then(|index| arguments.get(index).copied());
        let client_target = target.is_some_and(|target| {
            self.fact(target).is_client_controlled()
                && !matches!(
                    target,
                    Expression::Var(Var::Name(entity))
                        if self.guards.owned_entities.contains(&entity.token().to_string())
                )
        });
        // The server chose the kind of entity, but not which one.
        let kind_checked = target.is_some_and(|target| {
            matches!(
                target,
                Expression::Var(Var::Name(entity))
                    if self.guards.kind_checked_entities.contains(&entity.token().to_string())
            )
        });
        let client_value = native
            .values
            .iter()
            .filter_map(|index| arguments.get(*index))
            .any(|value| self.fact(value).is_client_controlled());
        let (severity, target_category, value_detail, target_detail) = match native.effect {
            NativeEffect::Weapon => (
                Severity::High,
                "client-identity",
                format!("Client-controlled weapon or ammunition reaches `{name}`."),
                format!("A client-chosen ped receives a weapon through `{name}`."),
            ),
            NativeEffect::PedState => (
                Severity::Medium,
                "client-entity",
                format!("Client-controlled health or armour reaches `{name}`."),
                format!("A client-chosen ped or entity reaches `{name}`."),
            ),
            NativeEffect::Entity => (
                Severity::Medium,
                "client-entity",
                String::new(),
                format!(
                    "A client-chosen entity reaches `{name}` without a check that the client owns it, such as `NetworkGetEntityOwner(entity) == source`."
                ),
            ),
            NativeEffect::Spawn => (
                Severity::Medium,
                "client-entity",
                format!(
                    "A client-chosen model reaches `{name}`, so the client decides what the server spawns."
                ),
                String::new(),
            ),
            NativeEffect::PlayerBucket => (
                Severity::Medium,
                "client-identity",
                format!("A client-chosen routing bucket reaches `{name}`."),
                format!("A client-chosen player is moved to another routing bucket by `{name}`."),
            ),
        };
        if client_value {
            self.report_asset(call, severity, "client-value-to-sink", &value_detail);
        }
        if client_target && kind_checked && target_category == "client-entity" {
            self.report_asset(
                call,
                Severity::Low,
                target_category,
                &format!(
                    "A client-chosen entity reaches `{name}`. A check limits its type or model, but not that the client owns it or stands by it; review whether any entity of that kind may be changed."
                ),
            );
        } else if client_target {
            self.report_asset(call, severity, target_category, &target_detail);
        }
        if native.effect == NativeEffect::Weapon
            && !client_value
            && !client_target
            && !self.guards.authorization
        {
            self.report(
                call,
                Severity::Medium,
                "missing-authorization",
                &format!("`{name}` grants a weapon without a server-side authorization guard."),
            );
        }
    }

    /// Notes client data passed to a call through a table FXSEC cannot
    /// resolve, such as a module table of the resource or a framework
    /// without a contract, so a handler that pays through it is not
    /// reported as clean. A bare global is left out: resources do not share
    /// globals, so one the resource does not define is a native. Lua's
    /// standard tables, FiveM's `Citizen` and `json`, configuration roots,
    /// tables some contract describes, player objects, and handler locals
    /// are left out too.
    fn note_unresolved_call(
        &mut self,
        call: &FunctionCall,
        target: &str,
        arguments: &[&Expression],
    ) {
        let Some((root, _)) = target.split_once('.') else {
            return;
        };
        if matches!(
            root,
            "string"
                | "table"
                | "math"
                | "os"
                | "io"
                | "utf8"
                | "coroutine"
                | "debug"
                | "Citizen"
                | "json"
                | "exports"
        ) || self.is_server_config_root(root)
            || self.policy.describes_table(root)
            || self.is_player_receiver(root)
            || self.parameter_names.contains(root)
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
            || !arguments
                .iter()
                .any(|argument| self.fact(argument).is_client_influenced())
        {
            return;
        }
        self.report(
            call,
            Severity::Info,
            "unresolved-call",
            &format!(
                "Client data reaches `{target}`, which FXSEC cannot resolve to a helper or a policy contract; a money, item, or permission change inside it is not reported."
            ),
        );
    }

    /// Reports client data reaching a money operation. A balance set to a
    /// client value is as severe as an addition; a set to a server value is
    /// not treated as a reward, because the resulting change depends on the
    /// previous balance, which FXSEC does not model.
    fn inspect_money_sink(&mut self, call: &FunctionCall, sink: &SinkCall) {
        let value_severity = if sink.kind == SinkKind::MoneyRemove {
            Severity::High
        } else {
            Severity::Critical
        };
        self.report_client_asset_value(
            call,
            sink.amount,
            value_severity,
            "client-value-to-sink",
            "Client-controlled value reaches a money operation.",
        );
        if sink
            .amount
            .is_some_and(|amount| self.fact(amount).is_bounded_client_value())
        {
            self.report_asset(
                call,
                Severity::Medium,
                "client-value-to-sink",
                "A range-limited client value reaches a money operation.",
            );
        }
        let client_recipient = self.recipient_is_client_controlled(&sink.recipient);
        if client_recipient {
            self.report_asset(
                call,
                Severity::High,
                "client-identity",
                "Client-controlled identity reaches a money operation.",
            );
        }
        if sink.kind == SinkKind::MoneyAdd
            && !sink.amount.is_some_and(|amount| {
                self.fact(amount).is_client_controlled()
                    || self.fact(amount).is_bounded_client_value()
            })
            && !client_recipient
        {
            let recipient_is_source = self.recipient_is_source(&sink.recipient);
            self.report_reward_or_bad_guard(call, sink.amount, recipient_is_source);
        }
    }

    fn inspect_inventory_sink(&mut self, call: &FunctionCall, sink: &SinkCall) {
        if sink.kind == SinkKind::InventoryRemove {
            self.observe_counted_removal(sink);
        }
        let paid_catalog_item =
            sink.kind == SinkKind::InventoryAdd && self.paid_catalog_grant(sink);
        if sink.kind == SinkKind::InventoryAdd && !paid_catalog_item {
            self.report_client_asset_value(
                call,
                sink.item,
                Severity::Critical,
                "client-value-to-sink",
                "Client-controlled item reaches an inventory operation.",
            );
        }
        self.report_client_asset_value(
            call,
            sink.amount,
            Severity::Critical,
            "client-value-to-sink",
            "Client-controlled amount reaches an inventory operation.",
        );
        let client_recipient = self.recipient_is_client_controlled(&sink.recipient);
        if client_recipient {
            self.report_asset(
                call,
                Severity::High,
                "client-identity",
                "Client-controlled identity reaches an inventory operation.",
            );
        }
        if sink.kind == SinkKind::InventoryAdd
            && !client_recipient
            && ![sink.item, sink.amount]
                .into_iter()
                .flatten()
                .any(|argument| self.fact(argument).is_client_controlled())
        {
            self.report_protected_inventory_operation(call, sink);
        }
        if sink.kind == SinkKind::InventoryAdd {
            if paid_catalog_item {
                self.guards.payment.paid_item = None;
            } else if self.paid_fixed_grant(sink) || self.paid_fixed_item_grant(sink) {
                self.guards.payment.paid_fixed_item = false;
            }
        }
    }

    /// A single unit of the paid catalog item granted to the paying client.
    fn paid_catalog_grant(&self, sink: &SinkCall) -> bool {
        sink.item.is_some_and(|item| {
            matches!(item, Expression::Var(Var::Name(name))
                if self.guards.payment.paid_item.as_deref() == Some(name.token().to_string().as_str()))
        }) && self.recipient_is_source(&sink.recipient)
            && sink.amount.is_some_and(is_single_item)
    }

    pub(super) fn report_reward_or_bad_guard(
        &mut self,
        call: &FunctionCall,
        amount: Option<&Expression>,
        recipient_is_source: bool,
    ) {
        let sold_price_matches = amount.is_some_and(|amount| {
            matches!(amount, Expression::Var(Var::Name(name))
                if self.guards.payment.sold_price.as_deref() == Some(name.token().to_string().as_str()))
        });
        let verified_sale = sold_price_matches && recipient_is_source;
        if sold_price_matches {
            self.guards.payment.sold_price = None;
        }
        if verified_sale {
            return;
        }
        if self.guards.payment.paid_fixed_item
            && recipient_is_source
            && amount.is_some_and(|amount| self.is_server_reward_amount(amount))
        {
            // A fixed amount paid for by a checked fixed payment, such as
            // items sold to the server at a fixed price.
            self.guards.payment.paid_fixed_item = false;
            return;
        }
        if self.client_guard_for(&[amount]) && !self.guards.reward_is_protected() {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected reward.",
            );
        } else if amount.is_some_and(|amount| self.is_server_reward_amount(amount))
            && !self.guards.reward_is_protected()
        {
            self.report_unguarded_reward(
                call,
                "A server-configured reward is reachable without a verified entitlement or applicable server-side guards.",
            );
        }
    }

    pub(super) fn is_server_reward_amount(&self, expression: &Expression) -> bool {
        match expression {
            Expression::Number(_) => true,
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator {
                unop: UnOp::Minus(_),
                expression,
            } => self.is_server_reward_amount(expression),
            Expression::BinaryOperator {
                lhs,
                binop: BinOp::Plus(_) | BinOp::Minus(_) | BinOp::Star(_) | BinOp::Slash(_),
                rhs,
            } => self.is_server_reward_amount(lhs) && self.is_server_reward_amount(rhs),
            _ => self.fact(expression) == ValueFact::ServerConfigured,
        }
    }

    fn report_protected_inventory_operation(&mut self, call: &FunctionCall, sink: &SinkCall) {
        let is_weapon = sink
            .item
            .is_some_and(|item| item.to_string().contains("weapon_"));
        if self.client_guard_for(&[sink.item, sink.amount])
            && !self.guards.authorization
            && !self.paid_fixed_grant(sink)
        {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected inventory operation.",
            );
        } else if is_weapon && !self.guards.authorization && !self.paid_fixed_grant(sink) {
            self.report(
                call,
                Severity::Medium,
                "missing-authorization",
                "A protected inventory operation lacks a server-side authorization guard.",
            );
        } else if !is_weapon && self.is_unguarded_item_reward(sink) {
            self.report_unguarded_reward(
                call,
                "A server-configured item grant is reachable without a verified entitlement or applicable server-side guards.",
            );
        }
    }

    /// A grant of a server-fixed item and amount that the triggering client
    /// can repeat for free. As for weapons, a verified authorization (job,
    /// ACE, or permission check) is accepted as entitlement; otherwise the
    /// grant needs a checked payment, or a distance or authorization guard
    /// with a cooldown, as money rewards do.
    fn is_unguarded_item_reward(&self, sink: &SinkCall) -> bool {
        sink.item.is_some_and(|item| {
            matches!(item, Expression::String(_))
                || self.fact(item) == ValueFact::ServerConfigured
                // A client choice among the items a server list allows.
                || self.fact(item).is_bounded_client_value()
        }) && sink
            .amount
            .is_none_or(|amount| self.is_server_reward_amount(amount))
            && !self.guards.authorization
            && !self.paid_fixed_item_grant(sink)
            && !self.guards.reward_is_protected()
    }

    /// A grant of a server-fixed item to the client after a checked fixed
    /// payment in money or items, which the grant consumes.
    fn paid_fixed_item_grant(&self, sink: &SinkCall) -> bool {
        self.guards.payment.paid_fixed_item
            && self.recipient_is_source(&sink.recipient)
            && sink.item.is_some_and(|item| {
                matches!(item, Expression::String(_))
                    || self.fact(item) == ValueFact::ServerConfigured
            })
    }

    /// A single unit of a fixed item granted to the client after a checked
    /// payment of a fixed price.
    fn paid_fixed_grant(&self, sink: &SinkCall) -> bool {
        self.guards.payment.paid_fixed_item
            && sink
                .item
                .is_some_and(|item| matches!(item, Expression::String(_)))
            && self.recipient_is_source(&sink.recipient)
            && sink.amount.is_some_and(is_single_item)
    }
}

/// The static target of a sink call. Static bracket keys are resolved, so
/// `exports['oxmysql']:query(...)` matches `exports.oxmysql.query`.
fn sink_target(call: &FunctionCall) -> Option<String> {
    policy_call_target(call).or_else(|| call_or_method_target(call))
}

pub(super) fn is_single_item(expression: &Expression) -> bool {
    static_number(expression) == Some(1.0)
}
