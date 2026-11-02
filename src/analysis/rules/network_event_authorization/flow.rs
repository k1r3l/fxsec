use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use full_moon::{
    ast::{
        Assignment, BinOp, Block, Call, Expression, Field, FunctionArgs, FunctionBody,
        FunctionCall, If, LastStmt, LocalAssignment, NumericFor, Prefix, Stmt, Suffix, UnOp, Var,
    },
    node::Node,
};

use crate::analysis::{Finding, Location, Severity, lua::constant_string};

use super::{
    RULE_ID,
    model::{EventModel, Handler, ParameterTrust},
    policy::CooldownSpec,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ValueFact {
    ClientControlled,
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
    fn join(self, other: Self) -> Self {
        use ValueFact::*;
        match (self, other) {
            (ClientControlled, _) | (_, ClientControlled) => ClientControlled,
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

    fn is_client_controlled(self) -> bool {
        self == Self::ClientControlled
    }

    fn is_bounded_client_value(self) -> bool {
        self == Self::Bounded
    }
}

pub(super) fn analyze(
    model: &EventModel,
    cooldowns: &[CooldownSpec],
    resource_name: &str,
) -> Vec<Finding> {
    model
        .handlers()
        .iter()
        .flat_map(|handler| analyze_handler(handler, cooldowns, resource_name))
        .collect()
}

fn analyze_handler(
    handler: &Handler,
    cooldowns: &[CooldownSpec],
    resource_name: &str,
) -> Vec<Finding> {
    let mut visitor = FlowVisitor::new(&handler.path, handler, cooldowns, resource_name);
    visitor.analyze_block(handler.body.block());
    visitor.findings
}

#[derive(Clone, Default)]
struct Guards {
    authorization: bool,
    ace_privilege: bool,
    distance: bool,
    cooldown_table: Option<String>,
    cooldown_written_table: Option<String>,
    client_controlled: bool,
    shop_player: Option<String>,
    catalog_price: Option<(String, String)>,
    validated_price: Option<(String, String)>,
    paid_item: Option<String>,
    paid_fixed_item: bool,
    sold_price: Option<String>,
}

impl Guards {
    fn reward_is_protected(&self) -> bool {
        self.ace_privilege
            || ((self.authorization || self.distance)
                && self.cooldown_table.is_some()
                && self.cooldown_table == self.cooldown_written_table)
    }

    fn join(&self, other: &Self) -> Self {
        Self {
            authorization: self.authorization && other.authorization,
            ace_privilege: self.ace_privilege && other.ace_privilege,
            distance: self.distance && other.distance,
            cooldown_table: (self.cooldown_table == other.cooldown_table)
                .then(|| self.cooldown_table.clone())
                .flatten(),
            cooldown_written_table: (self.cooldown_written_table == other.cooldown_written_table)
                .then(|| self.cooldown_written_table.clone())
                .flatten(),
            client_controlled: self.client_controlled && other.client_controlled,
            shop_player: same_option(&self.shop_player, &other.shop_player),
            catalog_price: same_option(&self.catalog_price, &other.catalog_price),
            validated_price: same_option(&self.validated_price, &other.validated_price),
            paid_item: same_option(&self.paid_item, &other.paid_item),
            paid_fixed_item: self.paid_fixed_item && other.paid_fixed_item,
            sold_price: same_option(&self.sold_price, &other.sold_price),
        }
    }
}

fn same_option<T: Clone + PartialEq>(left: &Option<T>, right: &Option<T>) -> Option<T> {
    (left == right).then(|| left.clone()).flatten()
}

fn join_branch_facts(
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

struct FlowVisitor<'a> {
    path: &'a Path,
    cooldowns: &'a [CooldownSpec],
    resource_name: &'a str,
    facts: HashMap<String, ValueFact>,
    parameter_names: HashSet<String>,
    local_scopes: Vec<HashMap<String, Option<ValueFact>>>,
    rebound_table_paths: HashSet<String>,
    helpers: &'a HashMap<String, FunctionBody>,
    active_helpers: HashSet<String>,
    guards: Guards,
    terminated: bool,
    findings: Vec<Finding>,
}

impl<'a> FlowVisitor<'a> {
    fn new(
        path: &'a Path,
        handler: &'a Handler,
        cooldowns: &'a [CooldownSpec],
        resource_name: &'a str,
    ) -> Self {
        let mut facts = HashMap::from([(String::from("source"), ValueFact::TrustedSource)]);
        for parameter in &handler.parameters {
            facts.insert(
                parameter.name.clone(),
                match parameter.trust {
                    ParameterTrust::ClientControlled => ValueFact::ClientControlled,
                    ParameterTrust::TrustedSource => ValueFact::TrustedSource,
                    ParameterTrust::Callback => ValueFact::ServerDerived,
                },
            );
        }
        Self {
            path,
            cooldowns,
            resource_name,
            facts,
            parameter_names: handler
                .parameters
                .iter()
                .map(|parameter| parameter.name.clone())
                .collect(),
            local_scopes: Vec::new(),
            rebound_table_paths: HashSet::new(),
            helpers: &handler.helpers,
            active_helpers: HashSet::new(),
            guards: Guards::default(),
            terminated: false,
            findings: Vec::new(),
        }
    }

    fn fact(&self, expression: &Expression) -> ValueFact {
        match expression {
            Expression::Var(variable) => self.variable_fact(variable),
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.fact(expression),
            Expression::BinaryOperator { lhs, rhs, .. } => self.fact(lhs).join(self.fact(rhs)),
            Expression::TableConstructor(table) => table
                .fields()
                .iter()
                .map(|field| match field {
                    Field::ExpressionKey { key, value, .. } => {
                        self.fact(key).join(self.fact(value))
                    }
                    Field::NameKey { value, .. } | Field::NoKey(value) => self.fact(value),
                    #[allow(unreachable_patterns)]
                    _ => ValueFact::ServerDerived,
                })
                .fold(ValueFact::ServerDerived, ValueFact::join),
            Expression::FunctionCall(call) => self.call_result_fact(call),
            Expression::Number(_) | Expression::String(_) | Expression::Symbol(_) => {
                ValueFact::ServerDerived
            }
            _ => ValueFact::Unknown,
        }
    }

    fn variable_fact(&self, variable: &Var) -> ValueFact {
        match variable {
            Var::Name(name) => self
                .facts
                .get(&name.token().to_string())
                .copied()
                .or_else(|| {
                    (name.token().to_string() == "Config").then_some(ValueFact::ServerDerived)
                })
                .unwrap_or(ValueFact::Unknown),
            Var::Expression(expression) => {
                let path = static_field_path(expression).unwrap_or_else(|| expression.to_string());
                if let Some(fact) = self.facts.get(&path) {
                    return *fact;
                }
                let root = variable_root_name(expression);
                if root.as_deref() == Some("Config") && !self.is_shadowed_root("Config") {
                    if let Some(fact) = self.facts.get("Config") {
                        return *fact;
                    }
                    if let Some(field) = expression.suffixes().find_map(|suffix| match suffix {
                        Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                            Some(name.token().to_string())
                        }
                        _ => None,
                    }) && let Some(fact) = self.facts.get(&format!("Config.{field}"))
                    {
                        return *fact;
                    }
                    return ValueFact::ServerConfigured;
                }
                root.and_then(|name| self.facts.get(&name).copied())
                    .unwrap_or(ValueFact::Unknown)
            }
            #[allow(unreachable_patterns)]
            _ => ValueFact::Unknown,
        }
    }

    fn call_result_fact(&self, call: &FunctionCall) -> ValueFact {
        let target = call_target(call);
        if target
            .as_deref()
            .is_some_and(|target| self.is_shadowed_root(target) || self.is_rebound_target(target))
        {
            return ValueFact::Unknown;
        }
        let arguments = call_arguments(call);
        match target.as_deref() {
            Some("GetGameTimer") if arguments.is_empty() => ValueFact::ServerTimer,
            Some("tonumber") | Some("tostring") => arguments
                .first()
                .map(|argument| self.fact(argument))
                .unwrap_or(ValueFact::Unknown),
            Some("string.format") => arguments
                .iter()
                .map(|argument| self.fact(argument))
                .fold(ValueFact::ServerDerived, ValueFact::join),
            Some("GetPlayerPed") | Some("exports.qbx_core.GetPlayer") => arguments
                .first()
                .map(|argument| match self.fact(argument) {
                    ValueFact::TrustedSource | ValueFact::ServerDerived => {
                        if target.as_deref() == Some("exports.qbx_core.GetPlayer") {
                            ValueFact::ServerPlayer
                        } else {
                            ValueFact::ServerDerived
                        }
                    }
                    ValueFact::ClientControlled | ValueFact::Bounded => ValueFact::ClientControlled,
                    _ => ValueFact::Unknown,
                })
                .unwrap_or(ValueFact::Unknown),
            Some("GetEntityCoords") => arguments
                .first()
                .map(|argument| match self.fact(argument) {
                    ValueFact::ServerDerived | ValueFact::ServerCoordinates => {
                        ValueFact::ServerCoordinates
                    }
                    ValueFact::ClientControlled | ValueFact::Bounded => ValueFact::ClientControlled,
                    _ => ValueFact::Unknown,
                })
                .unwrap_or(ValueFact::Unknown),
            _ => ValueFact::Unknown,
        }
    }

    fn bind(&mut self, name: String, fact: ValueFact) {
        self.invalidate_purchase_name(&name);
        self.invalidate_cooldown_path(&name);
        if !self
            .local_scopes
            .iter()
            .any(|scope| scope.contains_key(&name))
        {
            self.rebound_table_paths.insert(name.clone());
        }
        if !name.contains(['.', '[']) {
            let prefix = format!("{name}.");
            self.facts.retain(|key, _| !key.starts_with(&prefix));
        }
        self.facts.insert(name, fact);
    }

    fn invalidate_purchase_name(&mut self, name: &str) {
        if self.guards.shop_player.as_deref() == Some(name) {
            self.guards.shop_player = None;
        }
        if self
            .guards
            .catalog_price
            .as_ref()
            .is_some_and(|(price, item)| price == name || item == name)
        {
            self.guards.catalog_price = None;
            self.guards.validated_price = None;
        }
        if self
            .guards
            .validated_price
            .as_ref()
            .is_some_and(|(price, item)| price == name || item == name)
        {
            self.guards.validated_price = None;
        }
        if self.guards.paid_item.as_deref() == Some(name) {
            self.guards.paid_item = None;
        }
        if self.guards.sold_price.as_deref() == Some(name) {
            self.guards.sold_price = None;
        }
    }

    fn invalidate_cooldown_path(&mut self, path: &str) {
        let invalidates = |slot: &Option<String>| {
            slot.as_ref()
                .is_some_and(|slot| slot == path || slot.starts_with(&format!("{path}.")))
        };
        if invalidates(&self.guards.cooldown_table) {
            self.guards.cooldown_table = None;
        }
        if invalidates(&self.guards.cooldown_written_table) {
            self.guards.cooldown_written_table = None;
        }
    }

    fn bind_local(&mut self, name: String, fact: ValueFact) {
        if let Some(scope) = self.local_scopes.last_mut() {
            scope
                .entry(name.clone())
                .or_insert_with(|| self.facts.get(&name).copied());
            let prefix = format!("{name}.");
            for (key, value) in self
                .facts
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
            {
                scope.entry(key.clone()).or_insert(Some(*value));
            }
        }
        self.bind(name, fact);
    }

    fn table_field_facts(&self, expression: &Expression) -> Vec<(String, ValueFact)> {
        let Expression::TableConstructor(table) = expression else {
            return Vec::new();
        };
        table
            .fields()
            .iter()
            .filter_map(|field| match field {
                Field::NameKey { key, value, .. } => {
                    Some((key.token().to_string(), self.fact(value)))
                }
                _ => None,
            })
            .collect()
    }

    fn bind_table_fields(&mut self, name: &str, fields: &[(String, ValueFact)]) {
        for (key, fact) in fields {
            let path = format!("{name}.{key}");
            if let Some(scope) = self.local_scopes.last_mut()
                && scope.contains_key(name)
            {
                scope
                    .entry(path.clone())
                    .or_insert_with(|| self.facts.get(&path).copied());
            }
            self.facts.insert(path, *fact);
        }
    }

    fn is_shadowed_root(&self, target: &str) -> bool {
        let root = target.split('.').next().unwrap_or(target);
        if self.facts.get(root) == Some(&ValueFact::ServerPlayer)
            && target
                .strip_prefix(&format!("{root}.Functions."))
                .is_some_and(|method| {
                    matches!(
                        method,
                        "AddMoney" | "RemoveMoney" | "AddItem" | "RemoveItem"
                    )
                })
        {
            return false;
        }
        self.parameter_names.contains(root)
            || self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(root))
    }

    fn is_rebound_target(&self, target: &str) -> bool {
        self.rebound_table_paths
            .iter()
            .any(|path| target == path || target.starts_with(&format!("{path}.")))
    }

    fn report(
        &mut self,
        call: &FunctionCall,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        let position = call.start_position().unwrap_or_default();
        self.findings.push(Finding {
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
        });
    }

    fn report_client_argument(
        &mut self,
        call: &FunctionCall,
        arguments: &[&Expression],
        index: usize,
        severity: Severity,
        category: &'static str,
        detail: &str,
    ) {
        if arguments
            .get(index)
            .is_some_and(|argument| self.fact(argument).is_client_controlled())
        {
            self.report(call, severity, category, detail);
        }
    }

    fn report_bounded_client_argument(
        &mut self,
        call: &FunctionCall,
        arguments: &[&Expression],
        index: usize,
        detail: &str,
    ) {
        if arguments
            .get(index)
            .is_some_and(|argument| self.fact(argument).is_bounded_client_value())
        {
            self.report(call, Severity::Medium, "client-value-to-sink", detail);
        }
    }

    fn inspect_sink(&mut self, call: &FunctionCall) {
        let Some(target) = call_target(call) else {
            return;
        };
        if self.is_shadowed_root(&target) {
            return;
        }
        let arguments = call_arguments(call);

        if is_money_sink(&target) {
            let value_severity = if target.ends_with(".RemoveMoney") {
                Severity::High
            } else {
                Severity::Critical
            };
            let (recipient, value) = if arguments.len() >= 3 {
                (0, 2)
            } else {
                (usize::MAX, 1)
            };
            self.report_client_argument(
                call,
                &arguments,
                value,
                value_severity,
                "client-value-to-sink",
                "Client-controlled value reaches a money operation.",
            );
            self.report_bounded_client_argument(
                call,
                &arguments,
                value,
                "A range-limited client value reaches a money operation.",
            );
            if recipient != usize::MAX {
                self.report_client_argument(
                    call,
                    &arguments,
                    recipient,
                    Severity::High,
                    "client-identity",
                    "Client-controlled identity reaches a money operation.",
                );
            }
            if target.ends_with(".AddMoney")
                && !arguments.get(value).is_some_and(|argument| {
                    self.fact(argument).is_client_controlled()
                        || self.fact(argument).is_bounded_client_value()
                })
                && (recipient == usize::MAX
                    || !arguments
                        .get(recipient)
                        .is_some_and(|argument| self.fact(argument).is_client_controlled()))
            {
                self.report_reward_or_bad_guard(
                    call,
                    arguments.get(value).copied(),
                    arguments.get(recipient).copied(),
                );
            }
            return;
        }

        if is_inventory_sink(&target) {
            let paid_catalog_item = target.ends_with(".AddItem")
                && arguments.get(1).is_some_and(|item| {
                    matches!(item, Expression::Var(Var::Name(name))
                        if self.guards.paid_item.as_deref() == Some(name.token().to_string().as_str()))
                        && arguments.first().is_some_and(|recipient| self.fact(recipient) == ValueFact::TrustedSource)
                        && arguments.get(2).is_some_and(|amount| is_single_item(amount))
                });
            if target.ends_with(".AddItem") && !paid_catalog_item {
                self.report_client_argument(
                    call,
                    &arguments,
                    1,
                    Severity::Critical,
                    "client-value-to-sink",
                    "Client-controlled item reaches an inventory operation.",
                );
            }
            self.report_client_argument(
                call,
                &arguments,
                2,
                Severity::Critical,
                "client-value-to-sink",
                "Client-controlled amount reaches an inventory operation.",
            );
            self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::High,
                "client-identity",
                "Client-controlled identity reaches an inventory operation.",
            );
            if target.ends_with(".AddItem")
                && !arguments
                    .iter()
                    .take(3)
                    .any(|argument| self.fact(argument).is_client_controlled())
            {
                self.report_protected_inventory_operation(call, &arguments);
            }
            if target.ends_with(".AddItem") {
                if paid_catalog_item {
                    self.guards.paid_item = None;
                } else if self.paid_fixed_grant(&arguments) {
                    self.guards.paid_fixed_item = false;
                }
            }
            return;
        }

        if target == "DropPlayer" && !self.guards.authorization {
            let severity = if self.guards.client_controlled
                || arguments
                    .first()
                    .is_some_and(|argument| self.fact(argument).is_client_controlled())
            {
                Severity::High
            } else {
                Severity::Medium
            };
            let category = if self.guards.client_controlled {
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

        if target.starts_with("MySQL.") {
            self.report_client_argument(
                call,
                &arguments,
                0,
                Severity::Critical,
                "sqli",
                "Client-controlled value is interpolated into an SQL query.",
            );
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
            _ => {}
        }
    }

    fn report_reward_or_bad_guard(
        &mut self,
        call: &FunctionCall,
        amount: Option<&Expression>,
        recipient: Option<&Expression>,
    ) {
        let sold_price_matches = amount.is_some_and(|amount| {
            matches!(amount, Expression::Var(Var::Name(name))
                if self.guards.sold_price.as_deref() == Some(name.token().to_string().as_str()))
        });
        let verified_sale = sold_price_matches
            && recipient.is_some_and(|recipient| self.fact(recipient) == ValueFact::TrustedSource);
        if sold_price_matches {
            self.guards.sold_price = None;
        }
        if verified_sale {
            return;
        }
        if self.guards.client_controlled && !self.guards.reward_is_protected() {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected reward.",
            );
        } else if amount.is_some_and(|amount| self.is_server_reward_amount(amount))
            && !self.guards.reward_is_protected()
        {
            self.report(
                call,
                Severity::Medium,
                "unguarded-reward",
                "A server-configured reward is reachable without a verified entitlement or applicable server-side guards.",
            );
        }
    }

    fn is_server_reward_amount(&self, expression: &Expression) -> bool {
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

    fn report_protected_inventory_operation(
        &mut self,
        call: &FunctionCall,
        arguments: &[&Expression],
    ) {
        let item = arguments.get(1).copied();
        let is_weapon = item.is_some_and(|item| item.to_string().contains("weapon_"));
        if self.guards.client_controlled
            && !self.guards.authorization
            && !self.paid_fixed_grant(arguments)
        {
            self.report(
                call,
                Severity::High,
                "guard-on-client-data",
                "A client-controlled condition is used as the only guard for a protected inventory operation.",
            );
        } else if is_weapon && !self.guards.authorization && !self.paid_fixed_grant(arguments) {
            self.report(
                call,
                Severity::Medium,
                "missing-authorization",
                "A protected inventory operation lacks a server-side authorization guard.",
            );
        }
    }

    fn paid_fixed_grant(&self, arguments: &[&Expression]) -> bool {
        self.guards.paid_fixed_item
            && arguments
                .get(1)
                .is_some_and(|item| matches!(item, Expression::String(_)))
            && arguments
                .first()
                .is_some_and(|recipient| self.fact(recipient) == ValueFact::TrustedSource)
            && arguments
                .get(2)
                .is_some_and(|amount| is_single_item(amount))
    }
}

fn is_single_item(expression: &Expression) -> bool {
    static_number(expression) == Some(1.0)
}

fn is_money_sink(target: &str) -> bool {
    ["AddMoney", "RemoveMoney"].iter().any(|operation| {
        target == format!("exports.qbx_core.{operation}")
            || target.ends_with(&format!(".Functions.{operation}"))
    })
}

fn is_inventory_sink(target: &str) -> bool {
    ["AddItem", "RemoveItem"].iter().any(|operation| {
        target == format!("exports.ox_inventory.{operation}")
            || target.ends_with(&format!(".Functions.{operation}"))
    })
}

impl FlowVisitor<'_> {
    fn analyze_block(&mut self, block: &Block) {
        self.local_scopes.push(HashMap::new());
        for statement in block.stmts() {
            if self.terminated {
                break;
            }
            match statement {
                Stmt::LocalAssignment(assignment) => self.bind_local_assignment(assignment),
                Stmt::Assignment(assignment) => self.bind_assignment(assignment),
                Stmt::FunctionCall(call) => {
                    self.inspect_call_tree(call);
                    self.observe_cooldown_arm(call);
                }
                Stmt::If(statement) => self.analyze_if(statement),
                Stmt::Do(statement) => self.analyze_block(statement.block()),
                Stmt::GenericFor(statement) => {
                    for expression in statement.expressions() {
                        self.inspect_expression_calls(expression);
                    }
                    let fact = if statement
                        .expressions()
                        .iter()
                        .any(|expression| self.condition_uses_client_data(expression))
                    {
                        ValueFact::ClientControlled
                    } else {
                        ValueFact::Unknown
                    };
                    self.analyze_loop_body(
                        statement.block(),
                        statement
                            .names()
                            .iter()
                            .map(|name| (name.token().to_string(), fact))
                            .collect(),
                        false,
                    );
                }
                Stmt::NumericFor(statement) => {
                    self.inspect_expression_calls(statement.start());
                    self.inspect_expression_calls(statement.end());
                    if let Some(step) = statement.step() {
                        self.inspect_expression_calls(step);
                    }
                    match numeric_for_runs(statement) {
                        Some(true) => self.analyze_loop_body(
                            statement.block(),
                            vec![(
                                statement.index_variable().token().to_string(),
                                ValueFact::ServerDerived,
                            )],
                            true,
                        ),
                        None => self.analyze_loop_body(
                            statement.block(),
                            vec![(
                                statement.index_variable().token().to_string(),
                                ValueFact::ServerDerived,
                            )],
                            false,
                        ),
                        Some(false) => {}
                    }
                }
                Stmt::Repeat(statement) => self.analyze_block(statement.block()),
                Stmt::While(statement) => {
                    self.inspect_expression_calls(statement.condition());
                    match static_truth(statement.condition()) {
                        Some(true) => self.analyze_block(statement.block()),
                        None => self.analyze_optional_loop(statement.block()),
                        Some(false) => {}
                    }
                }
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
        if !self.terminated
            && let Some(LastStmt::Return(statement)) = block.last_stmt()
        {
            for expression in statement.returns() {
                self.inspect_expression_calls(expression);
            }
            self.terminated = true;
        }
        self.exit_scope();
    }

    fn exit_scope(&mut self) {
        for (name, previous) in self.local_scopes.pop().expect("block scope") {
            self.invalidate_purchase_name(&name);
            self.invalidate_cooldown_path(&name);
            if let Some(previous) = previous {
                self.facts.insert(name, previous);
            } else {
                self.facts.remove(&name);
            }
        }
    }

    fn analyze_loop_body(
        &mut self,
        block: &Block,
        bindings: Vec<(String, ValueFact)>,
        must_run: bool,
    ) {
        self.local_scopes.push(HashMap::new());
        for (name, fact) in bindings {
            self.bind_local(name, fact);
        }
        if must_run {
            self.analyze_block(block);
        } else {
            self.analyze_optional_loop(block);
        }
        self.exit_scope();
    }

    fn bind_local_assignment(&mut self, assignment: &LocalAssignment) {
        let values = assignment
            .expressions()
            .iter()
            .map(|expression| {
                self.inspect_expression_calls(expression);
                self.fact(expression)
            })
            .collect::<Vec<_>>();
        let fields = assignment
            .expressions()
            .iter()
            .map(|expression| self.table_field_facts(expression))
            .collect::<Vec<_>>();
        for (index, name) in assignment.names().iter().enumerate() {
            let name = name.token().to_string();
            self.bind_local(
                name.clone(),
                values.get(index).copied().unwrap_or(ValueFact::Unknown),
            );
            if let Some(expression) = assignment.expressions().iter().nth(index) {
                self.record_purchase_binding(&name, expression);
            }
            if let Some(fields) = fields.get(index) {
                self.bind_table_fields(&name, fields);
            }
        }
    }

    fn record_purchase_binding(&mut self, name: &str, expression: &Expression) {
        if let Expression::FunctionCall(call) = expression
            && call_target(call).as_deref() == Some("exports.qbx_core.GetPlayer")
            && self.call_result_fact(call) == ValueFact::ServerPlayer
            && call_arguments(call)
                .first()
                .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource)
        {
            self.guards.shop_player = Some(name.to_owned());
        }
        if let Some(item) = self.catalog_item_lookup(expression) {
            self.guards.catalog_price = Some((name.to_owned(), item));
        }
    }

    fn catalog_item_lookup(&self, expression: &Expression) -> Option<String> {
        let Expression::Var(Var::Expression(variable)) = expression else {
            return None;
        };
        let Prefix::Name(root) = variable.prefix() else {
            return None;
        };
        if root.token().to_string() != "Config"
            || self.is_shadowed_root("Config")
            || !matches!(
                self.fact(expression),
                ValueFact::ServerDerived | ValueFact::ServerConfigured
            )
            || self
                .facts
                .get("Config.prices")
                .is_some_and(|fact| *fact != ValueFact::ServerDerived)
        {
            return None;
        }
        let suffixes = variable.suffixes().collect::<Vec<_>>();
        let [
            Suffix::Index(full_moon::ast::Index::Dot { name: table, .. }),
            Suffix::Index(full_moon::ast::Index::Brackets {
                expression: item, ..
            }),
        ] = suffixes.as_slice()
        else {
            return None;
        };
        if table.token().to_string() != "prices" {
            return None;
        }
        let Expression::Var(Var::Name(item)) = item else {
            return None;
        };
        let item = item.token().to_string();
        (self.facts.get(&item) == Some(&ValueFact::ClientControlled)).then_some(item)
    }

    fn analyze_optional_loop(&mut self, block: &Block) {
        let entry_facts = self.facts.clone();
        let entry_guards = self.guards.clone();
        let entry_rebound_tables = self.rebound_table_paths.clone();
        self.analyze_block(block);
        if !self.terminated {
            self.facts = join_branch_facts(&[
                (entry_facts, entry_guards.clone()),
                (self.facts.clone(), self.guards.clone()),
            ]);
            self.guards = entry_guards.join(&self.guards);
        } else {
            self.facts = entry_facts;
            self.guards = entry_guards;
            self.rebound_table_paths = entry_rebound_tables;
            self.terminated = false;
        }
    }

    fn bind_assignment(&mut self, assignment: &Assignment) {
        let values = assignment
            .expressions()
            .iter()
            .map(|expression| {
                self.inspect_expression_calls(expression);
                self.fact(expression)
            })
            .collect::<Vec<_>>();
        let fields = assignment
            .expressions()
            .iter()
            .map(|expression| self.table_field_facts(expression))
            .collect::<Vec<_>>();
        for (index, variable) in assignment.variables().iter().enumerate() {
            let fact = values.get(index).copied().unwrap_or(ValueFact::Unknown);
            if let Var::Expression(variable) = variable
                && let Some(slot) = self.source_indexed_slot(variable)
            {
                if self.guards.cooldown_written_table.as_deref() == Some(slot.as_str()) {
                    self.guards.cooldown_written_table = None;
                }
                if assignment
                    .expressions()
                    .iter()
                    .nth(index)
                    .is_some_and(|value| self.is_future_timer_write(value))
                {
                    self.guards.cooldown_written_table = Some(slot);
                }
            }
            match variable {
                Var::Name(name) => {
                    let name = name.token().to_string();
                    self.bind(name.clone(), fact);
                    if let Some(expression) = assignment.expressions().iter().nth(index) {
                        self.record_purchase_binding(&name, expression);
                    }
                    if let Some(fields) = fields.get(index) {
                        self.bind_table_fields(&name, fields);
                    }
                }
                Var::Expression(expression) => {
                    if variable_root_name(expression).as_deref()
                        == self.guards.shop_player.as_deref()
                    {
                        self.guards.shop_player = None;
                    }
                    if let Some(path) = static_field_path(expression) {
                        self.invalidate_cooldown_path(&path);
                        if !self.local_scopes.iter().any(|scope| {
                            scope.contains_key(path.split('.').next().unwrap_or(&path))
                        }) {
                            self.rebound_table_paths.insert(path.clone());
                        }
                        self.facts.insert(path, fact);
                    } else if let Some(root) = variable_root_name(expression) {
                        let aggregate =
                            self.facts.get(&root).copied().unwrap_or(ValueFact::Unknown);
                        self.facts.insert(root, aggregate.join(fact));
                    }
                }
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    fn is_future_timer_write(&self, value: &Expression) -> bool {
        match value {
            Expression::Parentheses { expression, .. } => self.is_future_timer_write(expression),
            Expression::BinaryOperator {
                lhs,
                binop: BinOp::Plus(_),
                rhs,
            } => {
                (self.is_timer_value(lhs)
                    && static_number(rhs).is_some_and(|delay| delay.is_finite() && delay > 0.0))
                    || (self.is_timer_value(rhs)
                        && static_number(lhs).is_some_and(|delay| delay.is_finite() && delay > 0.0))
            }
            _ => false,
        }
    }

    fn is_timer_value(&self, expression: &Expression) -> bool {
        match expression {
            Expression::Parentheses { expression, .. } => self.is_timer_value(expression),
            Expression::FunctionCall(call) => self.call_result_fact(call) == ValueFact::ServerTimer,
            Expression::Var(Var::Name(_)) => self.fact(expression) == ValueFact::ServerTimer,
            _ => false,
        }
    }

    fn inspect_expression_calls(&mut self, expression: &Expression) {
        match expression {
            Expression::FunctionCall(call) => self.inspect_call_tree(call),
            Expression::Var(Var::Expression(variable)) => {
                if let Prefix::Expression(prefix) = variable.prefix() {
                    self.inspect_expression_calls(prefix);
                }
                for suffix in variable.suffixes() {
                    self.inspect_suffix_calls(suffix);
                }
            }
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => {
                self.inspect_expression_calls(expression);
            }
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.inspect_expression_calls(lhs);
                self.inspect_expression_calls(rhs);
            }
            Expression::TableConstructor(table) => self.inspect_table_calls(table),
            _ => {}
        }
    }

    fn inspect_table_calls(&mut self, table: &full_moon::ast::TableConstructor) {
        for field in table.fields() {
            match field {
                Field::ExpressionKey { key, value, .. } => {
                    self.inspect_expression_calls(key);
                    self.inspect_expression_calls(value);
                }
                Field::NameKey { value, .. } | Field::NoKey(value) => {
                    self.inspect_expression_calls(value);
                }
                _ => {}
            }
        }
    }

    fn inspect_suffix_calls(&mut self, suffix: &Suffix) {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                self.inspect_expression_calls(expression);
            }
            Suffix::Call(Call::AnonymousCall(args)) => self.inspect_arg_calls(args),
            Suffix::Call(Call::MethodCall(method)) => self.inspect_arg_calls(method.args()),
            _ => {}
        }
    }

    fn inspect_arg_calls(&mut self, args: &FunctionArgs) {
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                for argument in arguments {
                    self.inspect_expression_calls(argument);
                }
            }
            FunctionArgs::TableConstructor(table) => self.inspect_table_calls(table),
            _ => {}
        }
    }

    fn inspect_call_tree(&mut self, call: &FunctionCall) {
        if let Prefix::Expression(prefix) = call.prefix() {
            self.inspect_expression_calls(prefix);
        }
        for suffix in call.suffixes() {
            self.inspect_suffix_calls(suffix);
        }
        self.inspect_function_call(call);
    }

    fn analyze_if(&mut self, statement: &If) {
        let entry_facts = self.facts.clone();
        let entry_guards = self.guards.clone();
        let entry_rebound_tables = self.rebound_table_paths.clone();
        let mut outcomes = Vec::new();
        let mut rebound_outcomes = Vec::new();
        let mut may_reach_next = true;
        let mut remaining_guards = entry_guards.clone();
        let branches = std::iter::once((statement.condition(), statement.block())).chain(
            statement
                .else_if()
                .into_iter()
                .flatten()
                .map(|branch| (branch.condition(), branch.block())),
        );
        for (condition, block) in branches {
            if !may_reach_next {
                break;
            }
            self.facts = entry_facts.clone();
            self.guards = remaining_guards.clone();
            self.rebound_table_paths = entry_rebound_tables.clone();
            self.terminated = false;
            self.inspect_expression_calls(condition);
            let truth = static_truth(condition);
            if truth != Some(false) {
                self.record_condition_guard(condition, true);
                self.analyze_block(block);
                if !self.terminated && !block_returns(block) {
                    outcomes.push((self.facts.clone(), self.guards.clone()));
                    rebound_outcomes.push(self.rebound_table_paths.clone());
                }
            }
            if truth == Some(true) {
                may_reach_next = false;
            } else {
                self.facts = entry_facts.clone();
                self.guards = remaining_guards.clone();
                self.rebound_table_paths = entry_rebound_tables.clone();
                self.record_condition_guard(condition, false);
                remaining_guards = self.guards.clone();
            }
        }

        self.facts = entry_facts;
        self.guards = remaining_guards;
        self.rebound_table_paths = entry_rebound_tables;
        self.terminated = false;
        if may_reach_next && let Some(else_block) = statement.else_block() {
            self.analyze_block(else_block);
            if !self.terminated && !block_returns(else_block) {
                outcomes.push((self.facts.clone(), self.guards.clone()));
                rebound_outcomes.push(self.rebound_table_paths.clone());
            }
        } else if may_reach_next {
            if block_returns(statement.block())
                && statement.else_if().is_none()
                && static_truth(statement.condition()) != Some(false)
            {
                self.mark_bounded_client_values(statement.condition());
            }
            outcomes.push((self.facts.clone(), self.guards.clone()));
            rebound_outcomes.push(self.rebound_table_paths.clone());
        }
        if outcomes.is_empty() {
            self.terminated = true;
            return;
        }
        self.facts = join_branch_facts(&outcomes);
        self.rebound_table_paths = rebound_outcomes.into_iter().flatten().collect();
        self.terminated = false;
        self.guards = outcomes
            .iter()
            .map(|(_, guards)| guards.clone())
            .reduce(|left, right| left.join(&right))
            .unwrap_or(entry_guards);
    }

    fn record_condition_guard(&mut self, condition: &Expression, truth: bool) {
        self.guards.client_controlled |= self.condition_uses_client_data(condition);
        self.guards.authorization |= self.condition_is_authorization(condition, !truth);
        self.guards.ace_privilege |= self.condition_is_ace_privilege(condition, !truth);
        self.apply_transaction_guard(condition, truth);
        self.guards.distance |= self.condition_is_distance(condition, !truth);
        if let Some(table) = self.condition_cooldown_table(condition, !truth) {
            self.guards.cooldown_table = Some(table);
        }
    }

    fn condition_uses_client_data(&self, expression: &Expression) -> bool {
        if matches!(
            self.fact(expression),
            ValueFact::ClientControlled | ValueFact::Bounded
        ) {
            return true;
        }
        match expression {
            Expression::FunctionCall(call) => call_arguments(call)
                .iter()
                .any(|argument| self.condition_uses_client_data(argument)),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.condition_uses_client_data(lhs) || self.condition_uses_client_data(rhs)
            }
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => {
                self.condition_uses_client_data(expression)
            }
            Expression::Var(Var::Expression(variable)) => variable.suffixes().any(|suffix| {
                matches!(suffix, Suffix::Index(full_moon::ast::Index::Brackets { expression, .. })
                    if self.condition_uses_client_data(expression))
            }),
            _ => false,
        }
    }

    fn apply_transaction_guard(&mut self, condition: &Expression, desired_truth: bool) {
        if let Some((price, item)) = &self.guards.catalog_price
            && condition_proves(condition, desired_truth, &|atom, truth| {
                truth
                    && matches!(atom, Expression::Var(Var::Name(name)) if name.token().to_string() == *price)
            })
        {
            self.guards.validated_price = Some((price.clone(), item.clone()));
        }
        if let Some(payment) = direct_checked_call(condition)
            && condition_proves(condition, desired_truth, &|atom, truth| {
                truth && self.verified_payment(atom).is_some()
            })
            && let Some(purchased_item) = self.verified_payment(payment)
        {
            match purchased_item {
                Some(item) => self.guards.paid_item = Some(item),
                None => self.guards.paid_fixed_item = true,
            }
        }
        if let Some(removal) = direct_checked_call(condition)
            && condition_proves(condition, desired_truth, &|atom, truth| {
                truth && self.verified_sale_removal(atom).is_some()
            })
            && let Some(price) = self.verified_sale_removal(removal)
        {
            self.guards.sold_price = Some(price);
        }
    }

    fn verified_payment(&self, expression: &Expression) -> Option<Option<String>> {
        let Expression::FunctionCall(call) = expression else {
            return None;
        };
        let player = self.guards.shop_player.as_deref()?;
        if call_target(call).as_deref() != Some(&format!("{player}.Functions.RemoveMoney")) {
            return None;
        }
        let arguments = call_arguments(call);
        if !matches!(arguments.first(), Some(Expression::String(_))) {
            return None;
        }
        let price = *arguments.get(1)?;
        if static_number(price).is_some_and(|amount| amount.is_finite() && amount > 0.0) {
            return Some(None);
        }
        let (validated_price, item) = self.guards.validated_price.as_ref()?;
        matches!(price, Expression::Var(Var::Name(name)) if name.token().to_string() == *validated_price)
            .then(|| Some(item.clone()))
    }

    fn verified_sale_removal(&self, expression: &Expression) -> Option<String> {
        let Expression::FunctionCall(call) = expression else {
            return None;
        };
        let target = call_target(call)?;
        if target != "exports.ox_inventory.RemoveItem" || self.is_shadowed_root(&target) {
            return None;
        }
        let (price, item) = self.guards.validated_price.as_ref()?;
        let arguments = call_arguments(call);
        if arguments.first().is_none_or(|source| self.fact(source) != ValueFact::TrustedSource)
            || !arguments.get(1).is_some_and(|value| {
                matches!(value, Expression::Var(Var::Name(name)) if name.token().to_string() == *item)
            })
            || !arguments.get(2).is_some_and(|amount| is_single_item(amount))
        {
            return None;
        }
        Some(price.clone())
    }

    fn condition_is_authorization(&self, condition: &Expression, after_return: bool) -> bool {
        condition_proves(condition, !after_return, &|atom, truth| match atom {
            Expression::FunctionCall(_) => self.trusted_ace_atom(atom, truth),
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let Expression::Var(Var::Expression(variable)) = &**lhs else {
                    return false;
                };
                let Some(path) = static_field_path(variable) else {
                    return false;
                };
                self.facts.iter().any(|(name, fact)| {
                    *fact == ValueFact::ServerPlayer
                        && path == format!("{name}.PlayerData.job.name")
                        && ["PlayerData", "PlayerData.job", "PlayerData.job.name"]
                            .iter()
                            .all(|field| !self.facts.contains_key(&format!("{name}.{field}")))
                }) && matches!(&**rhs, Expression::String(_))
                    && matches!(
                        (binop, truth),
                        (BinOp::TwoEqual(_), true) | (BinOp::TildeEqual(_), false)
                    )
            }
            _ => false,
        })
    }

    fn condition_is_ace_privilege(&self, condition: &Expression, after_return: bool) -> bool {
        condition_proves(condition, !after_return, &|atom, truth| {
            self.trusted_ace_atom(atom, truth)
        })
    }

    fn trusted_ace_atom(&self, atom: &Expression, truth: bool) -> bool {
        let Expression::FunctionCall(call) = atom else {
            return false;
        };
        truth
            && call_target(call).as_deref() == Some("IsPlayerAceAllowed")
            && !self.is_shadowed_root("IsPlayerAceAllowed")
            && !self.is_rebound_target("IsPlayerAceAllowed")
            && call_arguments(call)
                .first()
                .is_some_and(|argument| self.fact(argument) == ValueFact::TrustedSource)
            && matches!(call_arguments(call).get(1), Some(Expression::String(_)))
    }

    fn condition_is_distance(&self, condition: &Expression, after_return: bool) -> bool {
        condition_proves(condition, !after_return, &|atom, truth| {
            if self.condition_uses_client_data(atom) {
                return false;
            }
            let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
                return false;
            };
            let left = self.has_server_distance(lhs);
            let right = self.has_server_distance(rhs);
            left != right && comparison_proves_not_greater(binop, truth, left)
        })
    }

    fn has_server_distance(&self, expression: &Expression) -> bool {
        let Expression::UnaryOperator {
            unop: UnOp::Hash(_),
            expression,
        } = without_parentheses(expression)
        else {
            return false;
        };
        let Expression::BinaryOperator {
            lhs,
            binop: BinOp::Minus(_),
            rhs,
        } = without_parentheses(expression)
        else {
            return false;
        };
        let left = self.is_server_coordinate_value(lhs);
        let right = self.is_server_coordinate_value(rhs);
        let other = if left { rhs } else { lhs };
        left != right
            && matches!(
                self.fact(other),
                ValueFact::ServerDerived
                    | ValueFact::ServerConfigured
                    | ValueFact::ServerCoordinates
            )
    }

    fn is_server_coordinate_value(&self, expression: &Expression) -> bool {
        match without_parentheses(expression) {
            Expression::FunctionCall(call) => {
                self.call_result_fact(call) == ValueFact::ServerCoordinates
            }
            Expression::Var(Var::Name(_)) => self.fact(expression) == ValueFact::ServerCoordinates,
            _ => false,
        }
    }

    fn condition_cooldown_table(
        &self,
        condition: &Expression,
        after_return: bool,
    ) -> Option<String> {
        if let Some(table) = self.source_indexed_table(condition)
            && condition_proves(condition, !after_return, &|atom, truth| {
                let Expression::BinaryOperator { lhs, binop, rhs } = atom else {
                    return false;
                };
                let left = self.source_indexed_table(lhs).as_deref() == Some(table.as_str());
                let right = self.source_indexed_table(rhs).as_deref() == Some(table.as_str());
                let left_timer = self.is_timer_value(lhs);
                let right_timer = self.is_timer_value(rhs);
                ((left && right_timer && !right && !left_timer)
                    || (right && left_timer && !left && !right_timer))
                    && comparison_proves_not_greater(binop, truth, left)
            })
        {
            return Some(table);
        }

        self.cooldowns
            .iter()
            .filter(|spec| spec.resource == self.resource_name)
            .find(|spec| {
                condition_proves(condition, !after_return, &|atom, truth| {
                    let (call, active) = match atom {
                        Expression::FunctionCall(call) => (call, truth),
                        Expression::BinaryOperator { lhs, binop, rhs } => {
                            let (call, expected) = match
                                (without_parentheses(lhs), without_parentheses(rhs))
                            {
                                (Expression::FunctionCall(call), literal) => {
                                    (call, boolean_literal(literal))
                                }
                                (literal, Expression::FunctionCall(call)) => {
                                    (call, boolean_literal(literal))
                                }
                                _ => return false,
                            };
                            let Some(expected) = expected else { return false };
                            let active = match binop {
                                BinOp::TwoEqual(_) => truth == expected,
                                BinOp::TildeEqual(_) => truth != expected,
                                _ => return false,
                            };
                            (call, active)
                        }
                        _ => return false,
                    };
                    !active
                        && policy_call_target(call).as_deref() == Some(spec.check.as_str())
                        && !self.is_shadowed_root(&spec.check)
                        && !self.is_rebound_target(&spec.check)
                        && matches!(call_arguments(call).as_slice(), [source] if self.fact(source) == ValueFact::TrustedSource)
                })
            })
            .map(|spec| format!("policy:{}", spec.check))
    }

    fn observe_cooldown_arm(&mut self, call: &FunctionCall) {
        let Some(target) = policy_call_target(call) else {
            return;
        };
        if self.is_shadowed_root(&target)
            || self.is_rebound_target(&target)
            || !matches!(call_arguments(call).as_slice(), [source] if self.fact(source) == ValueFact::TrustedSource)
        {
            return;
        }
        if let Some(spec) = self.cooldowns.iter().find(|spec| {
            spec.resource == self.resource_name
                && spec.arm == target
                && self.guards.cooldown_table.as_deref()
                    == Some(format!("policy:{}", spec.check).as_str())
        }) {
            self.guards.cooldown_written_table = Some(format!("policy:{}", spec.check));
        }
    }

    fn source_indexed_table(&self, expression: &Expression) -> Option<String> {
        match expression {
            Expression::Var(Var::Expression(variable)) => self.source_indexed_slot(variable),
            Expression::BinaryOperator { lhs, rhs, .. } => self
                .source_indexed_table(lhs)
                .or_else(|| self.source_indexed_table(rhs)),
            Expression::Parentheses { expression, .. }
            | Expression::UnaryOperator { expression, .. } => self.source_indexed_table(expression),
            _ => None,
        }
    }

    fn source_indexed_slot(&self, variable: &full_moon::ast::VarExpression) -> Option<String> {
        let mut path = variable_root_name(variable)?;
        if self
            .facts
            .get(&path)
            .is_some_and(|fact| matches!(fact, ValueFact::ClientControlled | ValueFact::Bounded))
        {
            return None;
        }
        let mut indexed = false;
        for suffix in variable.suffixes() {
            match suffix {
                Suffix::Index(full_moon::ast::Index::Dot { name, .. }) if !indexed => {
                    path.push('.');
                    path.push_str(&name.token().to_string());
                }
                Suffix::Index(full_moon::ast::Index::Brackets { expression, .. })
                    if !indexed && self.fact(expression) == ValueFact::TrustedSource =>
                {
                    indexed = true;
                }
                _ => return None,
            }
        }
        (indexed
            && !self.facts.get(&path).is_some_and(|fact| {
                matches!(fact, ValueFact::ClientControlled | ValueFact::Bounded)
            })
            && !self
                .local_scopes
                .iter()
                .any(|scope| scope.contains_key(path.split('.').next().unwrap_or(&path)))
            && !self
                .rebound_table_paths
                .iter()
                .any(|rebound| path == *rebound || path.starts_with(&format!("{rebound}."))))
        .then_some(path)
    }

    fn mark_bounded_client_values(&mut self, condition: &Expression) {
        let mut terms = Vec::new();
        collect_or_terms(condition, &mut terms);
        let bounded = self
            .facts
            .iter()
            .filter(|(name, fact)| {
                if **fact != ValueFact::ClientControlled
                    || !terms.iter().any(|term| is_type_rejection(term, name))
                {
                    return false;
                }
                let lower = terms
                    .iter()
                    .find_map(|term| bound_rejection(term, name, true));
                let upper = terms
                    .iter()
                    .find_map(|term| bound_rejection(term, name, false));
                matches!((lower, upper), (Some(lower), Some(upper)) if lower < upper)
            })
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        for name in bounded {
            self.bind(name, ValueFact::Bounded);
        }
    }

    fn inspect_function_call(&mut self, call: &FunctionCall) {
        let Some(target) = call_target(call) else {
            return;
        };
        if self.is_shadowed_root(&target) {
            return;
        }
        let Some(helper) = self.helpers.get(&target).cloned() else {
            self.inspect_sink(call);
            return;
        };
        if self.active_helpers.len() >= 8 || !self.active_helpers.insert(target.clone()) {
            return;
        }

        let argument_facts = call_arguments(call)
            .iter()
            .map(|argument| self.fact(argument))
            .collect::<Vec<_>>();
        let mut child = Self {
            path: self.path,
            cooldowns: self.cooldowns,
            resource_name: self.resource_name,
            facts: self.facts.clone(),
            parameter_names: helper
                .parameters()
                .iter()
                .filter_map(|parameter| match parameter {
                    full_moon::ast::Parameter::Name(name) => Some(name.token().to_string()),
                    _ => None,
                })
                .collect(),
            local_scopes: Vec::new(),
            rebound_table_paths: self.rebound_table_paths.clone(),
            helpers: self.helpers,
            active_helpers: self.active_helpers.clone(),
            guards: self.guards.clone(),
            terminated: false,
            findings: Vec::new(),
        };
        for (parameter, fact) in helper.parameters().iter().zip(argument_facts) {
            if let full_moon::ast::Parameter::Name(name) = parameter {
                child.bind(name.token().to_string(), fact);
            }
        }
        child.analyze_block(helper.block());
        self.findings.extend(child.findings);
        self.active_helpers.remove(&target);
    }
}

fn block_returns(block: &Block) -> bool {
    matches!(block.last_stmt(), Some(LastStmt::Return(_)))
}

fn condition_proves(
    condition: &Expression,
    truth: bool,
    atom: &impl Fn(&Expression, bool) -> bool,
) -> bool {
    match condition {
        Expression::Parentheses { expression, .. } => condition_proves(expression, truth, atom),
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => condition_proves(expression, !truth, atom),
        Expression::BinaryOperator {
            lhs,
            binop: full_moon::ast::BinOp::And(_),
            rhs,
        } => {
            if truth {
                condition_proves(lhs, true, atom) || condition_proves(rhs, true, atom)
            } else {
                condition_proves(lhs, false, atom) && condition_proves(rhs, false, atom)
            }
        }
        Expression::BinaryOperator {
            lhs,
            binop: full_moon::ast::BinOp::Or(_),
            rhs,
        } => {
            if truth {
                condition_proves(lhs, true, atom) && condition_proves(rhs, true, atom)
            } else {
                condition_proves(lhs, false, atom) || condition_proves(rhs, false, atom)
            }
        }
        _ => atom(condition, truth),
    }
}

fn comparison_proves_not_greater(binop: &BinOp, truth: bool, measured_on_left: bool) -> bool {
    if measured_on_left {
        matches!(
            (binop, truth),
            (BinOp::GreaterThan(_), false) | (BinOp::LessThan(_), true)
        )
    } else {
        matches!(
            (binop, truth),
            (BinOp::LessThan(_), false) | (BinOp::GreaterThan(_), true)
        )
    }
}

fn direct_checked_call(condition: &Expression) -> Option<&Expression> {
    match condition {
        Expression::Parentheses { expression, .. }
        | Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => direct_checked_call(expression),
        Expression::FunctionCall(_) => Some(condition),
        _ => None,
    }
}

fn collect_or_terms<'a>(expression: &'a Expression, terms: &mut Vec<&'a Expression>) {
    match expression {
        Expression::Parentheses { expression, .. } => collect_or_terms(expression, terms),
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::Or(_),
            rhs,
        } => {
            collect_or_terms(lhs, terms);
            collect_or_terms(rhs, terms);
        }
        _ => terms.push(expression),
    }
}

fn is_type_rejection(expression: &Expression, name: &str) -> bool {
    let Expression::BinaryOperator {
        lhs,
        binop: BinOp::TildeEqual(_),
        rhs,
    } = expression
    else {
        return false;
    };
    lhs.to_string().replace(char::is_whitespace, "") == format!("type({name})")
        && matches!(&**rhs, Expression::String(_))
        && matches!(rhs.to_string().trim(), "'number'" | "\"number\"")
}

fn bound_rejection(expression: &Expression, name: &str, lower: bool) -> Option<f64> {
    let Expression::BinaryOperator { lhs, binop, rhs } = expression else {
        return None;
    };
    let expected_op = if lower {
        matches!(binop, BinOp::LessThan(_))
    } else {
        matches!(binop, BinOp::GreaterThan(_))
    };
    if !expected_op
        || !matches!(&**lhs, Expression::Var(Var::Name(value)) if value.token().to_string() == name)
    {
        return None;
    }
    static_number(rhs).filter(|value| value.is_finite())
}

fn static_truth(expression: &Expression) -> Option<bool> {
    match expression {
        Expression::Number(_) | Expression::String(_) | Expression::TableConstructor(_) => {
            Some(true)
        }
        Expression::Symbol(token) => match token.token().to_string().as_str() {
            "true" => Some(true),
            "false" | "nil" => Some(false),
            _ => None,
        },
        Expression::Parentheses { expression, .. } => static_truth(expression),
        _ => None,
    }
}

fn boolean_literal(expression: &Expression) -> Option<bool> {
    let Expression::Symbol(token) = expression else {
        return None;
    };
    match token.token().to_string().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn static_number(expression: &Expression) -> Option<f64> {
    match expression {
        Expression::Number(token) => token.token().to_string().parse().ok(),
        Expression::Parentheses { expression, .. } => static_number(expression),
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => static_number(expression).map(|value| -value),
        _ => None,
    }
}

fn numeric_for_runs(statement: &NumericFor) -> Option<bool> {
    let (Some(start), Some(end)) = (
        static_number(statement.start()),
        static_number(statement.end()),
    ) else {
        return None;
    };
    let step = match statement.step() {
        Some(expression) => static_number(expression)?,
        None => 1.0,
    };
    if !start.is_finite() || !end.is_finite() || !step.is_finite() || step == 0.0 {
        return None;
    }
    Some((end - start) / step >= 0.0)
}

fn without_parentheses(mut expression: &Expression) -> &Expression {
    while let Expression::Parentheses {
        expression: inner, ..
    } = expression
    {
        expression = inner;
    }
    expression
}

fn call_target(call: &FunctionCall) -> Option<String> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut target = name.token().to_string();
    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                target.push('.');
                target.push_str(&name.token().to_string());
            }
            Suffix::Call(Call::AnonymousCall(_)) => return Some(target),
            Suffix::Call(Call::MethodCall(method)) => {
                target.push('.');
                target.push_str(&method.name().token().to_string());
                return Some(target);
            }
            Suffix::Index(_) => return None,
            #[allow(unreachable_patterns)]
            _ => return None,
        }
    }
    None
}

fn policy_call_target(call: &FunctionCall) -> Option<String> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut target = name.token().to_string();
    let mut suffixes = call.suffixes().peekable();
    while let Some(suffix) = suffixes.next() {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                target.push('.');
                target.push_str(&name.token().to_string());
            }
            Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                let part = constant_string(expression)?;
                if !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    return None;
                }
                target.push('.');
                target.push_str(&part);
            }
            Suffix::Call(Call::AnonymousCall(_)) => {
                return suffixes.peek().is_none().then_some(target);
            }
            Suffix::Call(Call::MethodCall(method)) => {
                target.push('.');
                target.push_str(&method.name().token().to_string());
                return suffixes.peek().is_none().then_some(target);
            }
            #[allow(unreachable_patterns)]
            _ => return None,
        }
    }
    None
}

fn call_arguments(call: &FunctionCall) -> Vec<&Expression> {
    call.suffixes()
        .find_map(|suffix| match suffix {
            Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. })) => {
                Some(arguments.iter().collect())
            }
            Suffix::Call(Call::MethodCall(method)) => match method.args() {
                FunctionArgs::Parentheses { arguments, .. } => Some(arguments.iter().collect()),
                _ => Some(Vec::new()),
            },
            _ => None,
        })
        .unwrap_or_default()
}

fn variable_root_name(variable: &full_moon::ast::VarExpression) -> Option<String> {
    match variable.prefix() {
        Prefix::Name(name) => Some(name.token().to_string()),
        Prefix::Expression(_) => None,
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

fn static_field_path(variable: &full_moon::ast::VarExpression) -> Option<String> {
    let mut path = variable_root_name(variable)?;
    for suffix in variable.suffixes() {
        let Suffix::Index(full_moon::ast::Index::Dot { name, .. }) = suffix else {
            return None;
        };
        path.push('.');
        path.push_str(&name.token().to_string());
    }
    Some(path)
}
