use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};

use full_moon::{
    ast::{
        Assignment, Block, Expression, FunctionBody, FunctionCall, FunctionDeclaration, GenericFor,
        If, LastStmt, LocalAssignment, LocalFunction, NumericFor, Parameter, Prefix, Repeat,
        Return, Suffix, UnOp, Var, While,
    },
    node::Node,
    visitors::{Visit, Visitor},
};

use crate::analysis::{
    ExecutionSide, Resource, SourceFile,
    lua::{call_arguments, call_string_argument, constant_string},
    resource::{manifest_glob_matches, normalize_manifest_path},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParameterTrust {
    ClientControlled,
    TrustedSource,
    Callback,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandlerKind {
    NetworkEvent,
    Callback,
}

#[derive(Clone, Debug)]
#[allow(
    dead_code,
    reason = "The event-flow component consumes this handler contract after reachability is established."
)]
pub(crate) struct HandlerParameter {
    pub name: String,
    pub trust: ParameterTrust,
}

#[derive(Clone, Debug)]
#[allow(
    dead_code,
    reason = "The event-flow component consumes this handler contract after reachability is established."
)]
pub(crate) struct Handler {
    pub event_name: String,
    pub kind: HandlerKind,
    pub parameters: Vec<HandlerParameter>,
    pub body: FunctionBody,
    pub helpers: HashMap<String, FunctionBody>,
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
}

#[derive(Default)]
pub(crate) struct EventModel {
    handlers: Vec<Handler>,
    local_handlers: Vec<Handler>,
    incomplete: bool,
}

impl EventModel {
    pub(crate) fn from_resource(resource: &Resource) -> Self {
        let mut collector = EventCollector::default();
        let source_events = ordered_server_sources(resource)
            .into_iter()
            .map(|source| {
                collector.path = source.path().to_path_buf();
                collector.top_level_continues = true;
                collector.top_level_diverges = false;
                collector.visit_ast(source.ast());
                SourceEvents {
                    path: source.path().to_path_buf(),
                    registrations: std::mem::take(&mut collector.registrations),
                    terminal_arms: std::mem::take(&mut collector.terminal_arms),
                }
            })
            .collect::<Vec<_>>();

        let registered_events = source_events
            .iter()
            .flat_map(|source| {
                source
                    .registrations
                    .iter()
                    .map(move |registration| (source, registration))
            })
            .filter_map(|(source, registration)| match registration {
                Registration::Network {
                    event_name, path, ..
                } => Some((
                    event_name.clone(),
                    source.path.clone(),
                    path.clone(),
                    source.terminal_arms.clone(),
                )),
                Registration::Callback { .. } | Registration::Handler { .. } => None,
            })
            .collect::<Vec<_>>();

        let mut model = Self {
            incomplete: collector.truncated,
            ..Self::default()
        };
        for source in source_events {
            for registration in source.registrations {
                match registration {
                    Registration::Network {
                        event_name,
                        handler,
                        helpers,
                        line,
                        column,
                        ..
                    } => {
                        if let Some(handler) = handler {
                            model.handlers.push(build_handler(
                                event_name,
                                HandlerKind::NetworkEvent,
                                handler,
                                HandlerContext::new(source.path.clone(), helpers, line, column),
                            ));
                        }
                    }
                    Registration::Callback {
                        event_name,
                        signature,
                        handler,
                        helpers,
                        line,
                        column,
                        ..
                    } => {
                        if let Some(handler) = handler {
                            model.handlers.push(build_handler_with_signature(
                                event_name,
                                HandlerKind::Callback,
                                signature,
                                handler,
                                HandlerContext::new(source.path.clone(), helpers, line, column),
                            ));
                        }
                    }
                    Registration::Handler {
                        event_name,
                        handler,
                        helpers,
                        path,
                        line,
                        column,
                    } => {
                        let Some(handler) = handler else {
                            continue;
                        };
                        let is_network = registered_events.iter().any(
                            |(name, origin, network_path, terminal_arms)| {
                                name == &event_name
                                    && (origin != &source.path
                                        || (paths_compatible(network_path, &path)
                                            && !terminal_arms.iter().any(|terminal| {
                                                terminal
                                                    .path
                                                    .iter()
                                                    .all(|branch| network_path.contains(branch))
                                                    && (line, column)
                                                        > (terminal.end_line, terminal.end_column)
                                            })))
                            },
                        );
                        let target = if is_network {
                            &mut model.handlers
                        } else {
                            &mut model.local_handlers
                        };
                        target.push(build_handler(
                            event_name,
                            HandlerKind::NetworkEvent,
                            handler,
                            HandlerContext::new(source.path.clone(), helpers, line, column),
                        ));
                    }
                }
            }
        }
        model
    }

    #[allow(
        dead_code,
        reason = "The event-flow component consumes reachable handlers after this reachability-only component."
    )]
    pub(crate) fn handlers(&self) -> &[Handler] {
        &self.handlers
    }

    pub(crate) fn local_handlers(&self) -> &[Handler] {
        &self.local_handlers
    }

    pub(crate) fn is_complete(&self) -> bool {
        !self.incomplete
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum HandlerSignature {
    Network,
    OxLibCallback,
    QbCoreCallback,
}

#[derive(Clone, Copy)]
enum RegistrationSpec {
    Network {
        target: &'static str,
    },
    Callback {
        target: &'static str,
        signature: HandlerSignature,
    },
}

const REGISTRATION_SPECS: [RegistrationSpec; 4] = [
    RegistrationSpec::Network {
        target: "RegisterNetEvent",
    },
    RegistrationSpec::Network {
        target: "RegisterServerEvent",
    },
    RegistrationSpec::Callback {
        target: "lib.callback.register",
        signature: HandlerSignature::OxLibCallback,
    },
    RegistrationSpec::Callback {
        target: "QBCore.Functions.CreateCallback",
        signature: HandlerSignature::QbCoreCallback,
    },
];

const MAX_MODEL_WORK: usize = 10_000;
const MAX_LOCAL_CALL_DEPTH: usize = 16;
const NATIVE_ROOTS: [&str; 9] = [
    "RegisterNetEvent",
    "RegisterServerEvent",
    "AddEventHandler",
    "lib",
    "QBCore",
    "Citizen",
    "CreateThread",
    "_G",
    "_ENV",
];
const NATIVE_FIELD_PATHS: [&str; 8] = [
    "lib",
    "lib.callback",
    "lib.callback.register",
    "QBCore",
    "QBCore.Functions",
    "QBCore.Functions.CreateCallback",
    "Citizen.CreateThread",
    "CreateThread",
];

struct SourceEvents {
    path: PathBuf,
    registrations: Vec<Registration>,
    terminal_arms: Vec<TerminalExit>,
}

#[derive(Clone)]
struct TerminalExit {
    path: Vec<(usize, usize)>,
    end_line: usize,
    end_column: usize,
}

enum Registration {
    Network {
        event_name: String,
        handler: Option<FunctionBody>,
        helpers: HashMap<String, FunctionBody>,
        path: Vec<(usize, usize)>,
        line: usize,
        column: usize,
    },
    Callback {
        event_name: String,
        signature: HandlerSignature,
        handler: Option<FunctionBody>,
        helpers: HashMap<String, FunctionBody>,
        line: usize,
        column: usize,
    },
    Handler {
        event_name: String,
        handler: Option<FunctionBody>,
        helpers: HashMap<String, FunctionBody>,
        path: Vec<(usize, usize)>,
        line: usize,
        column: usize,
    },
}

fn ordered_server_sources(resource: &Resource) -> Vec<&SourceFile> {
    let mut candidates = resource
        .files()
        .iter()
        .filter(|source| {
            matches!(
                source.execution_side(),
                ExecutionSide::Server | ExecutionSide::Shared
            )
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| left.path().cmp(right.path()));

    let mut entries = resource
        .manifests()
        .iter()
        .enumerate()
        .flat_map(|(manifest_index, manifest)| {
            manifest
                .model()
                .server
                .iter()
                .chain(manifest.model().shared.iter())
                .map(move |entry| (manifest_index, entry))
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|(manifest_index, entry)| (*manifest_index, entry.line, entry.column));

    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    for (_, entry) in entries {
        if entry.value.starts_with('@') || entry.value.contains("://") {
            continue;
        }
        for source in &candidates {
            let Ok(relative) = source.path().strip_prefix(resource.root()) else {
                continue;
            };
            let relative = normalize_manifest_path(&relative.to_string_lossy());
            if manifest_glob_matches(&entry.value, &relative)
                && seen.insert(source.path().to_path_buf())
            {
                ordered.push(*source);
            }
        }
    }
    ordered.extend(
        candidates
            .into_iter()
            .filter(|source| seen.insert(source.path().to_path_buf())),
    );
    ordered
}

#[derive(Default)]
struct EventCollector {
    path: PathBuf,
    scopes: Vec<HashMap<String, Binding>>,
    scope_ids: Vec<usize>,
    next_scope_id: usize,
    globals: HashMap<String, Binding>,
    invalidated_native_fields: HashSet<String>,
    execution_contexts: Vec<bool>,
    top_level_continues: bool,
    function_continues: Vec<bool>,
    top_level_diverges: bool,
    function_diverges: Vec<bool>,
    diverging_bodies: HashSet<usize>,
    eager_bodies: HashSet<usize>,
    active_calls: HashSet<(usize, usize)>,
    call_bindings: HashMap<usize, Vec<Binding>>,
    pending_local_calls: HashMap<usize, (String, FunctionBinding)>,
    pending_locals: Vec<Vec<(String, Binding)>>,
    pending_assignments: Vec<PendingAssignment>,
    registrations: Vec<Registration>,
    branch_path: Vec<(usize, usize)>,
    next_branch_id: usize,
    suppressed_if_depth: usize,
    work_units: usize,
    truncated: bool,
    terminal_arms: Vec<TerminalExit>,
}

struct PendingAssignment {
    bindings: Vec<(String, Binding)>,
    field_writes: Vec<(String, bool)>,
}

#[derive(Clone, PartialEq)]
enum Binding {
    Constant(String),
    Function(FunctionBinding),
    RegistrationAlias(RegistrationAlias),
    TableAlias(String),
    Unknown,
}

#[derive(Clone, PartialEq)]
struct FunctionBinding {
    body: Box<FunctionBody>,
    captured_names: Vec<HashSet<String>>,
    captured_scope_ids: Vec<usize>,
    captured_scopes: Vec<HashMap<String, Binding>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RegistrationAlias {
    Network,
    Callback(HandlerSignature),
    Handler,
}

#[derive(Clone, PartialEq)]
struct BranchState {
    scopes: Vec<HashMap<String, Binding>>,
    scope_ids: Vec<usize>,
    globals: HashMap<String, Binding>,
    invalidated_native_fields: HashSet<String>,
    continues: bool,
    diverges: bool,
}

fn paths_compatible(left: &[(usize, usize)], right: &[(usize, usize)]) -> bool {
    left.iter().all(|(id, arm)| {
        right
            .iter()
            .all(|(other_id, other_arm)| id != other_id || arm == other_arm)
    })
}

fn field_invalidates_target(fields: &HashSet<String>, target: &str) -> bool {
    fields
        .iter()
        .any(|field| target == field || target.starts_with(&format!("{field}.")))
}

fn static_truth(expression: &Expression) -> Option<bool> {
    match expression {
        Expression::Symbol(token) => match token.token().to_string().as_str() {
            "true" => Some(true),
            "false" | "nil" => Some(false),
            _ => None,
        },
        Expression::Number(_) | Expression::String(_) | Expression::Function(_) => Some(true),
        Expression::Parentheses { expression, .. } => static_truth(expression),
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

fn numeric_for_iteration_count(statement: &NumericFor) -> Option<usize> {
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
    let span = (end - start) / step;
    if span < 0.0 {
        Some(0)
    } else {
        Some((span.floor() + 1.0).min(4.0) as usize)
    }
}

#[derive(Default)]
struct BreakScanner {
    found: bool,
    returns: bool,
}

impl Visitor for BreakScanner {
    fn visit_last_stmt(&mut self, statement: &LastStmt) {
        self.found |= matches!(statement, LastStmt::Break(_));
        self.returns |= matches!(statement, LastStmt::Return(_));
    }
}

fn merge_bindings<'a>(
    maps: impl IntoIterator<Item = &'a HashMap<String, Binding>>,
) -> HashMap<String, Binding> {
    let maps = maps.into_iter().collect::<Vec<_>>();
    let keys = maps
        .iter()
        .flat_map(|map| map.keys().cloned())
        .collect::<HashSet<_>>();
    keys.into_iter()
        .map(|name| {
            let first = maps[0].get(&name);
            let binding = if first.is_some() && maps.iter().all(|map| map.get(&name) == first) {
                first.cloned().unwrap_or(Binding::Unknown)
            } else {
                Binding::Unknown
            };
            (name, binding)
        })
        .collect()
}

impl Visitor for EventCollector {
    fn visit_block(&mut self, _: &full_moon::ast::Block) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        self.push_scope();
    }

    fn visit_block_end(&mut self, _: &full_moon::ast::Block) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if self.work_units < MAX_MODEL_WORK {
            self.refresh_closed_captures();
        }
        let _ = self.scopes.pop();
        let _ = self.scope_ids.pop();
    }

    fn visit_function_body(&mut self, body: &FunctionBody) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        let key = body as *const _ as usize;
        let eager = self.eager_bodies.contains(&key);
        let arguments = self.call_bindings.remove(&key).unwrap_or_default();
        self.execution_contexts.push(eager);
        self.function_continues.push(true);
        self.function_diverges.push(false);
        self.push_scope();
        for (index, parameter) in body.parameters().iter().enumerate() {
            if let Parameter::Name(name) = parameter {
                self.bind_current(
                    name.token().to_string(),
                    arguments.get(index).cloned().unwrap_or(Binding::Unknown),
                );
            }
        }
    }

    fn visit_function_body_end(&mut self, body: &FunctionBody) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if self.work_units < MAX_MODEL_WORK {
            self.refresh_closed_captures();
        }
        let _ = self.scopes.pop();
        let _ = self.scope_ids.pop();
        let _ = self.execution_contexts.pop();
        let _ = self.function_continues.pop();
        let position = body.start_position().unwrap_or_default();
        if self.function_diverges.pop() == Some(true)
            && self
                .active_calls
                .contains(&(position.line(), position.character()))
        {
            self.diverging_bodies.insert(body as *const _ as usize);
        }
    }

    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if !self.is_executing() {
            self.pending_locals.push(Vec::new());
            return;
        }
        if !self.consume_work() {
            self.pending_locals.push(Vec::new());
            return;
        }
        let bindings = assignment
            .names()
            .iter()
            .enumerate()
            .map(|(index, name)| {
                // Lua binds every declared local, including names with no matching
                // right-hand-side expression (which receive nil).  Keeping that
                // Unknown binding is essential: it shadows a same-named native.
                let binding = assignment
                    .expressions()
                    .iter()
                    .nth(index)
                    .map(|expression| self.binding_for_expression(expression))
                    .unwrap_or(Binding::Unknown);
                (name.token().to_string(), binding)
            })
            .collect::<Vec<_>>();
        self.pending_locals.push(bindings);
    }

    fn visit_local_assignment_end(&mut self, _: &LocalAssignment) {
        if self.suppressed_if_depth > 0 {
            return;
        }
        if let Some(bindings) = self.pending_locals.pop() {
            for (name, binding) in bindings {
                self.bind_current(name, binding);
            }
        }
    }

    fn visit_local_function(&mut self, function: &LocalFunction) {
        if !self.is_executing() || self.suppressed_if_depth > 0 || !self.consume_work() {
            return;
        }
        let name = function.name().token().to_string();
        let mut captured_names = self.scope_names();
        if let Some(names) = captured_names.last_mut() {
            names.insert(name.clone());
        }
        self.bind_current(
            name,
            Binding::Function(FunctionBinding {
                body: Box::new(function.body().clone()),
                captured_names,
                captured_scope_ids: self.scope_ids.clone(),
                captured_scopes: self.scopes.clone(),
            }),
        );
    }

    fn visit_function_declaration(&mut self, function: &FunctionDeclaration) {
        if !self.is_executing() || self.suppressed_if_depth > 0 || !self.consume_work() {
            return;
        }
        let mut names = function
            .name()
            .names()
            .iter()
            .map(|name| name.token().to_string());
        let Some(mut target) = names.next() else {
            return;
        };
        for name in names {
            target.push('.');
            target.push_str(&name);
        }
        if let Some(method) = function.name().method_name() {
            target.push('.');
            target.push_str(&method.token().to_string());
        }
        if target.contains('.') {
            self.mark_native_field_write(&target);
        } else {
            self.assign(target, Binding::Unknown);
        }
    }

    fn visit_assignment(&mut self, assignment: &Assignment) {
        if !self.is_executing() || self.suppressed_if_depth > 0 {
            return;
        }
        if !self.consume_work() {
            self.pending_assignments.push(PendingAssignment {
                bindings: Vec::new(),
                field_writes: Vec::new(),
            });
            return;
        }

        let bindings = assignment
            .variables()
            .iter()
            .enumerate()
            .filter_map(|(index, variable)| {
                let Var::Name(name) = variable else {
                    return None;
                };
                let binding = assignment
                    .expressions()
                    .iter()
                    .nth(index)
                    .map(|expression| self.binding_for_expression(expression))
                    .unwrap_or(Binding::Unknown);
                Some((name.token().to_string(), binding))
            })
            .collect::<Vec<_>>();
        let field_writes = assignment
            .variables()
            .iter()
            .filter_map(|variable| {
                variable_write_target(variable, &|expression| self.static_field_key(expression))
            })
            .filter(|(target, dynamic)| *dynamic || target.contains('.'))
            .collect::<Vec<_>>();
        self.pending_assignments.push(PendingAssignment {
            bindings,
            field_writes,
        });
    }

    fn visit_assignment_end(&mut self, _: &Assignment) {
        if !self.is_executing() || self.suppressed_if_depth > 0 {
            return;
        }
        if let Some(pending) = self.pending_assignments.pop() {
            for (name, binding) in pending.bindings {
                self.assign(name, binding);
            }
            for (target, dynamic) in pending.field_writes {
                if dynamic {
                    self.mark_computed_field_write(&target);
                } else {
                    self.mark_native_field_write(&target);
                }
            }
        }
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        if !self.is_executing() || self.suppressed_if_depth > 0 || !self.consume_work() {
            return;
        }
        self.mark_immediately_executed_callback(call);
        self.mark_immediately_invoked_function(call);
        let Some(target) = event_call_target(call, &|expression| self.static_field_key(expression))
        else {
            return;
        };
        if !target.contains('.')
            && let Some(Binding::Function(function)) = self.resolve(&target).cloned()
        {
            self.pending_local_calls
                .insert(call as *const _ as usize, (target, function));
            return;
        }
        let alias = self.resolve(&target).and_then(|binding| match binding {
            Binding::RegistrationAlias(alias) => Some(alias),
            Binding::Constant(_)
            | Binding::Function(_)
            | Binding::TableAlias(_)
            | Binding::Unknown => None,
        });
        let position = call.start_position().unwrap_or_default();
        let line = position.line();
        let column = position.character();
        let helpers = self.visible_functions();

        let native_target = self.canonical_native_target(&target);
        let direct_native = native_target
            .as_ref()
            .is_some_and(|target| self.native_target_is_unshadowed(target));
        if matches!(alias, Some(RegistrationAlias::Handler))
            || (native_target.as_deref() == Some("AddEventHandler") && direct_native)
        {
            if let Some(event_name) = self.event_name(call) {
                self.registrations.push(Registration::Handler {
                    event_name,
                    handler: self.handler_argument(call, 1),
                    helpers,
                    path: self.branch_path.clone(),
                    line,
                    column,
                });
            }
            return;
        }

        match alias {
            Some(RegistrationAlias::Network) => self.record_network(call, helpers, line, column),
            Some(RegistrationAlias::Callback(signature)) => {
                self.record_callback(call, *signature, helpers, line, column)
            }
            Some(RegistrationAlias::Handler) => unreachable!("handled above"),
            None => {
                for spec in REGISTRATION_SPECS {
                    match spec {
                        RegistrationSpec::Network {
                            target: known_target,
                        } if native_target.as_deref() == Some(known_target) && direct_native => {
                            self.record_network(call, helpers, line, column);
                            return;
                        }
                        RegistrationSpec::Callback {
                            target: known_target,
                            signature,
                        } if native_target.as_deref() == Some(known_target) && direct_native => {
                            self.record_callback(call, signature, helpers, line, column);
                            return;
                        }
                        RegistrationSpec::Network { .. } | RegistrationSpec::Callback { .. } => {}
                    }
                }
            }
        }
    }

    fn visit_function_call_end(&mut self, call: &FunctionCall) {
        if self.suppressed_if_depth > 0 || !self.is_executing() {
            return;
        }
        if let Some((target, function)) = self
            .pending_local_calls
            .remove(&(call as *const _ as usize))
        {
            self.visit_called_local_function(&target, function, call);
        }
    }

    fn visit_if(&mut self, statement: &If) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        if !self.consume_work() {
            self.suppressed_if_depth = 1;
            return;
        }

        self.next_branch_id += 1;
        let branch_id = self.next_branch_id;
        let mut fallthrough = self.branch_state();
        let mut outcomes = Vec::new();
        let mut may_reach_next_arm = true;
        let arms = std::iter::once((statement.condition(), statement.block())).chain(
            statement
                .else_if()
                .into_iter()
                .flatten()
                .map(|arm| (arm.condition(), arm.block())),
        );
        for (arm_index, (condition, block)) in arms.enumerate() {
            if !may_reach_next_arm {
                break;
            }
            self.restore_branch_state(&fallthrough);
            condition.visit(self);
            fallthrough = self.branch_state();
            let truth = static_truth(condition);
            if truth != Some(false) {
                self.branch_path.push((branch_id, arm_index));
                block.visit(self);
                let _ = self.branch_path.pop();
                outcomes.push(self.branch_state());
            }
            if truth == Some(true) {
                may_reach_next_arm = false;
            }
        }
        if may_reach_next_arm {
            self.restore_branch_state(&fallthrough);
            if let Some(block) = statement.else_block() {
                let arm_index = statement.else_if().map_or(1, |arms| arms.len() + 1);
                self.branch_path.push((branch_id, arm_index));
                block.visit(self);
                let _ = self.branch_path.pop();
                outcomes.push(self.branch_state());
            } else {
                outcomes.push(fallthrough);
            }
        }
        self.merge_branch_states(outcomes);
        if !self.current_continues() && self.execution_contexts.is_empty() {
            self.record_terminal_exit(statement);
        }
        // The visitor will descend into this If again after this hook. The
        // branches were already visited with separate states above.
        self.suppressed_if_depth = 1;
    }

    fn visit_if_end(&mut self, _: &If) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_while(&mut self, statement: &While) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        statement.condition().visit(self);
        if self.consume_work() && static_truth(statement.condition()) != Some(false) {
            self.visit_optional_loop_body(statement.block(), &[], 1, true);
            if static_truth(statement.condition()) == Some(true) {
                let mut breaks = BreakScanner::default();
                statement.block().visit(&mut breaks);
                if !breaks.found {
                    let diverges = self.is_executing() && !breaks.returns;
                    self.set_current_continues(false);
                    if diverges {
                        self.set_current_diverges(true);
                    }
                }
            }
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_while_end(&mut self, _: &While) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_numeric_for(&mut self, statement: &NumericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        statement.start().visit(self);
        statement.end().visit(self);
        if let Some(step) = statement.step() {
            step.visit(self);
        }
        let count = numeric_for_iteration_count(statement);
        if self.consume_work() && count != Some(0) {
            let mut breaks = BreakScanner::default();
            statement.block().visit(&mut breaks);
            self.visit_optional_loop_body(
                statement.block(),
                &[statement.index_variable().token().to_string()],
                if breaks.found { 1 } else { count.unwrap_or(1) },
                count.is_none(),
            );
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_numeric_for_end(&mut self, _: &NumericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_generic_for(&mut self, statement: &GenericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        for expression in statement.expressions() {
            expression.visit(self);
        }
        if self.consume_work() {
            let names = statement
                .names()
                .iter()
                .map(|name| name.token().to_string())
                .collect::<Vec<_>>();
            self.visit_optional_loop_body(statement.block(), &names, 1, true);
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_generic_for_end(&mut self, _: &GenericFor) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_repeat(&mut self, statement: &Repeat) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth += 1;
            return;
        }
        if !self.is_executing() {
            return;
        }
        if self.consume_work() {
            // In Lua, locals declared in a repeat body remain visible to until.
            self.push_scope();
            for child in statement.block().stmts() {
                child.visit(self);
            }
            if let Some(last) = statement.block().last_stmt() {
                last.visit(self);
            }
            if self.is_executing() {
                statement.until().visit(self);
            }
            self.refresh_closed_captures();
            let _ = self.scopes.pop();
            let _ = self.scope_ids.pop();
            if static_truth(statement.until()) == Some(false) {
                let mut breaks = BreakScanner::default();
                statement.block().visit(&mut breaks);
                if !breaks.found {
                    let diverges = self.is_executing() && !breaks.returns;
                    self.set_current_continues(false);
                    if diverges {
                        self.set_current_diverges(true);
                    }
                }
            }
        }
        self.suppressed_if_depth = 1;
    }

    fn visit_repeat_end(&mut self, _: &Repeat) {
        if self.suppressed_if_depth > 0 {
            self.suppressed_if_depth -= 1;
        }
    }

    fn visit_return_end(&mut self, statement: &Return) {
        if self.suppressed_if_depth > 0 || !self.is_executing() {
            return;
        }
        if self.execution_contexts.is_empty() {
            self.record_terminal_exit(statement);
        }
        self.set_current_continues(false);
        self.set_current_diverges(false);
    }
}

impl EventCollector {
    fn static_field_key(&self, expression: &Expression) -> Option<String> {
        constant_string(expression).or_else(|| {
            let Expression::Var(Var::Name(name)) = expression else {
                return None;
            };
            match self.resolve(&name.token().to_string())? {
                Binding::Constant(value) => Some(value.clone()),
                _ => None,
            }
        })
    }

    fn visit_optional_loop_body(
        &mut self,
        block: &Block,
        names: &[String],
        iterations: usize,
        may_skip: bool,
    ) {
        let baseline = self.branch_state();
        for _ in 0..iterations {
            if !self.is_executing() || self.work_units >= MAX_MODEL_WORK {
                break;
            }
            let before_iteration = self.branch_state();
            self.push_scope();
            for name in names {
                self.bind_current(name.clone(), Binding::Unknown);
            }
            block.visit(self);
            self.refresh_closed_captures();
            let _ = self.scopes.pop();
            let _ = self.scope_ids.pop();
            if self.branch_state() == before_iteration {
                break;
            }
        }
        let after_iteration = self.branch_state();
        self.merge_branch_states(if may_skip {
            vec![baseline, after_iteration]
        } else {
            vec![after_iteration]
        });
    }

    fn record_terminal_exit(&mut self, node: &impl Node) {
        let end = node.end_position().unwrap_or_default();
        self.terminal_arms.push(TerminalExit {
            path: self.branch_path.clone(),
            end_line: end.line(),
            end_column: end.character(),
        });
    }

    fn consume_work(&mut self) -> bool {
        if self.work_units >= MAX_MODEL_WORK {
            self.truncated = true;
            return false;
        }
        self.work_units += 1;
        true
    }

    fn branch_state(&self) -> BranchState {
        BranchState {
            scopes: self.scopes.clone(),
            scope_ids: self.scope_ids.clone(),
            globals: self.globals.clone(),
            invalidated_native_fields: self.invalidated_native_fields.clone(),
            continues: self.current_continues(),
            diverges: self.current_diverges(),
        }
    }

    fn restore_branch_state(&mut self, state: &BranchState) {
        self.scopes = state.scopes.clone();
        self.scope_ids = state.scope_ids.clone();
        self.globals = state.globals.clone();
        self.invalidated_native_fields = state.invalidated_native_fields.clone();
        self.set_current_continues(state.continues);
        self.set_current_diverges(state.diverges);
    }

    fn merge_branch_states(&mut self, outcomes: Vec<BranchState>) {
        let continuing = outcomes
            .iter()
            .filter(|state| state.continues)
            .collect::<Vec<_>>();
        if continuing.is_empty() {
            self.set_current_continues(false);
            self.set_current_diverges(outcomes.iter().all(|state| state.diverges));
            return;
        }
        let first = continuing[0];
        self.scope_ids = first.scope_ids.clone();
        self.scopes = (0..first.scopes.len())
            .map(|index| merge_bindings(continuing.iter().map(|state| &state.scopes[index])))
            .collect();
        self.globals = merge_bindings(continuing.iter().map(|state| &state.globals));
        for root in NATIVE_ROOTS {
            if continuing
                .iter()
                .any(|state| !state.globals.contains_key(root))
            {
                self.globals.remove(root);
            }
        }
        self.invalidated_native_fields = NATIVE_FIELD_PATHS
            .iter()
            .filter(|target| {
                continuing
                    .iter()
                    .all(|state| field_invalidates_target(&state.invalidated_native_fields, target))
            })
            .map(|target| (*target).to_owned())
            .collect();
        self.set_current_continues(true);
        self.set_current_diverges(false);
    }

    fn binding_for_expression(&self, expression: &Expression) -> Binding {
        if let Some(value) = constant_string(expression) {
            return Binding::Constant(value);
        }
        if let Expression::Function(body) = expression {
            return Binding::Function(FunctionBinding {
                body: Box::new(body.body().clone()),
                captured_names: self.scope_names(),
                captured_scope_ids: self.scope_ids.clone(),
                captured_scopes: self.scopes.clone(),
            });
        }
        let Some(target) = static_value_target(expression, &|key| self.static_field_key(key))
        else {
            return Binding::Unknown;
        };
        if let Some(Binding::Constant(value)) = self.resolve(&target) {
            return Binding::Constant(value.clone());
        }
        if let Some(Binding::RegistrationAlias(alias)) = self.resolve(&target) {
            return Binding::RegistrationAlias(*alias);
        }
        if let Some(Binding::TableAlias(alias)) = self.resolve(&target) {
            return Binding::TableAlias(alias.clone());
        }
        if matches!(target.as_str(), "lib.callback" | "QBCore.Functions")
            && self.native_target_is_unshadowed(&target)
        {
            return Binding::TableAlias(target);
        }
        if let Some(canonical) = self.canonical_native_target(&target)
            && self.native_target_is_unshadowed(&canonical)
            && let Some(alias) = registration_alias_for_target(&canonical)
        {
            return Binding::RegistrationAlias(alias);
        }
        Binding::Unknown
    }

    fn visit_called_local_function(
        &mut self,
        target: &str,
        mut function: FunctionBinding,
        call: &FunctionCall,
    ) {
        let position = function.body.start_position().unwrap_or_default();
        let id = (position.line(), position.character());
        if self.active_calls.len() >= MAX_LOCAL_CALL_DEPTH {
            self.truncated = true;
            return;
        }
        if !self.active_calls.insert(id) {
            return;
        }
        let arguments = call_arguments(call)
            .into_iter()
            .map(|expression| self.argument_binding(expression))
            .collect();
        {
            let saved_scopes = std::mem::take(&mut self.scopes);
            let saved_scope_ids =
                std::mem::replace(&mut self.scope_ids, function.captured_scope_ids.clone());
            self.scopes = function
                .captured_names
                .iter()
                .enumerate()
                .map(|(index, names)| {
                    let scope = saved_scope_ids
                        .iter()
                        .position(|id| Some(id) == function.captured_scope_ids.get(index))
                        .and_then(|position| saved_scopes.get(position))
                        .or_else(|| function.captured_scopes.get(index));
                    scope
                        .into_iter()
                        .flat_map(|scope| scope.iter())
                        .filter(|(name, _)| names.contains(*name))
                        .map(|(name, binding)| (name.clone(), binding.clone()))
                        .collect()
                })
                .collect();
            let body = function.body.as_ref();
            let key = body as *const _ as usize;
            self.eager_bodies.insert(key);
            self.call_bindings.insert(key, arguments);
            body.visit(self);
            let diverges = self.diverging_bodies.remove(&key);
            self.eager_bodies.remove(&key);
            let executed_scopes = std::mem::replace(&mut self.scopes, saved_scopes);
            self.scope_ids = saved_scope_ids;
            for (index, scope) in executed_scopes.into_iter().enumerate() {
                if let Some(position) = self
                    .scope_ids
                    .iter()
                    .position(|id| Some(id) == function.captured_scope_ids.get(index))
                    && let Some(original) = self.scopes.get_mut(position)
                {
                    original.extend(scope);
                } else if let Some(captured) = function.captured_scopes.get_mut(index) {
                    *captured = scope;
                }
            }
            if let Some(Binding::Function(current)) = self.resolve_mut(target)
                && current.body == function.body
            {
                current.captured_scopes = function.captured_scopes;
            }
            if diverges {
                self.set_current_continues(false);
                self.set_current_diverges(true);
            }
        }
        self.active_calls.remove(&id);
    }

    fn argument_binding(&self, expression: &Expression) -> Binding {
        if let Expression::Var(Var::Name(name)) = expression
            && let Some(binding) = self.resolve(&name.token().to_string())
        {
            return binding.clone();
        }
        self.binding_for_expression(expression)
    }

    fn scope_names(&self) -> Vec<HashSet<String>> {
        self.scopes
            .iter()
            .map(|scope| scope.keys().cloned().collect())
            .collect()
    }

    fn push_scope(&mut self) {
        self.next_scope_id += 1;
        self.scope_ids.push(self.next_scope_id);
        self.scopes.push(HashMap::new());
    }

    fn refresh_closed_captures(&mut self) {
        let (Some(id), Some(scope)) = (self.scope_ids.last(), self.scopes.last()) else {
            return;
        };
        let scope = scope.clone();
        let update = |binding: &mut Binding| {
            let Binding::Function(function) = binding else {
                return;
            };
            let Some(index) = function
                .captured_scope_ids
                .iter()
                .position(|captured| captured == id)
            else {
                return;
            };
            function.captured_scopes[index] = scope
                .iter()
                .filter(|(name, _)| function.captured_names[index].contains(*name))
                .map(|(name, binding)| (name.clone(), binding.clone()))
                .collect();
        };
        let outer_count = self.scopes.len().saturating_sub(1);
        for outer in self.scopes.iter_mut().take(outer_count) {
            for binding in outer.values_mut() {
                update(binding);
            }
        }
        for binding in self.globals.values_mut() {
            update(binding);
        }
    }

    fn bind_current(&mut self, name: String, binding: Binding) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, binding);
        }
    }

    fn assign(&mut self, name: String, binding: Binding) {
        if let Some(scope) = self
            .scopes
            .iter_mut()
            .rev()
            .find(|scope| scope.contains_key(&name))
        {
            scope.insert(name, binding);
        } else {
            // A bare assignment without a visible local writes a Lua global.
            // Keep its value so subsequent calls cannot assume the original native.
            self.globals.insert(name, binding);
        }
    }

    fn is_executing(&self) -> bool {
        self.execution_contexts.last().copied().unwrap_or(true) && self.current_continues()
    }

    fn current_continues(&self) -> bool {
        self.function_continues
            .last()
            .copied()
            .unwrap_or(self.top_level_continues)
    }

    fn set_current_continues(&mut self, continues: bool) {
        if let Some(current) = self.function_continues.last_mut() {
            *current = continues;
        } else {
            self.top_level_continues = continues;
        }
    }

    fn current_diverges(&self) -> bool {
        self.function_diverges
            .last()
            .copied()
            .unwrap_or(self.top_level_diverges)
    }

    fn set_current_diverges(&mut self, diverges: bool) {
        if let Some(current) = self.function_diverges.last_mut() {
            *current = diverges;
        } else {
            self.top_level_diverges = diverges;
        }
    }

    fn native_target_is_unshadowed(&self, target: &str) -> bool {
        let root = target.split('.').next().unwrap_or(target);
        self.resolve(root).is_none()
            && !field_invalidates_target(&self.invalidated_native_fields, target)
    }

    fn canonical_native_target(&self, target: &str) -> Option<String> {
        let Some((root, suffix)) = target.split_once('.') else {
            return Some(target.to_owned());
        };
        if matches!(root, "_G" | "_ENV") {
            return self.resolve(root).is_none().then(|| suffix.to_owned());
        }
        if let Some(Binding::TableAlias(parent)) = self.resolve(root) {
            return Some(format!("{parent}.{suffix}"));
        }
        Some(target.to_owned())
    }

    fn mark_native_field_write(&mut self, target: &str) {
        let Some(target) = self.canonical_native_target(target) else {
            return;
        };
        if !target.contains('.') {
            self.assign(target, Binding::Unknown);
            return;
        }
        if self
            .resolve(target.split('.').next().unwrap_or(&target))
            .is_some()
        {
            return;
        }
        let is_known_target = REGISTRATION_SPECS.iter().any(|spec| {
            let known_target = match spec {
                RegistrationSpec::Network { target }
                | RegistrationSpec::Callback { target, .. } => *target,
            };
            known_target == target || known_target.starts_with(&format!("{target}."))
        }) || "Citizen.CreateThread" == target
            || "Citizen.CreateThread".starts_with(&format!("{target}."));
        if is_known_target {
            self.invalidated_native_fields.insert(target);
        }
    }

    fn mark_computed_field_write(&mut self, prefix: &str) {
        if matches!(prefix, "_G" | "_ENV") {
            if self.resolve(prefix).is_none() {
                for root in ["RegisterNetEvent", "RegisterServerEvent", "AddEventHandler"] {
                    self.globals.insert(root.to_owned(), Binding::Unknown);
                }
                for root in ["lib", "QBCore", "Citizen", "CreateThread"] {
                    self.invalidated_native_fields.insert(root.to_owned());
                }
            }
        } else {
            self.mark_native_field_write(prefix);
        }
    }

    fn resolve(&self, name: &str) -> Option<&Binding> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name))
            .or_else(|| self.globals.get(name))
    }

    fn resolve_mut(&mut self, name: &str) -> Option<&mut Binding> {
        if let Some(scope) = self
            .scopes
            .iter_mut()
            .rev()
            .find(|scope| scope.contains_key(name))
        {
            scope.get_mut(name)
        } else {
            self.globals.get_mut(name)
        }
    }

    fn visible_functions(&self) -> HashMap<String, FunctionBody> {
        let mut functions = HashMap::new();
        for scope in &self.scopes {
            for (name, binding) in scope {
                match binding {
                    Binding::Function(function) => {
                        functions.insert(name.clone(), function.body.as_ref().clone());
                    }
                    Binding::Constant(_)
                    | Binding::RegistrationAlias(_)
                    | Binding::TableAlias(_)
                    | Binding::Unknown => {
                        functions.remove(name);
                    }
                }
            }
        }
        functions
    }

    fn event_name(&self, call: &FunctionCall) -> Option<String> {
        call_string_argument(call, 0).or_else(|| {
            let expression = call_arguments(call).into_iter().next()?;
            let Expression::Var(Var::Name(name)) = expression else {
                return None;
            };
            match self.resolve(&name.token().to_string())? {
                Binding::Constant(value) => Some(value.clone()),
                Binding::Function(_)
                | Binding::RegistrationAlias(_)
                | Binding::TableAlias(_)
                | Binding::Unknown => None,
            }
        })
    }

    fn handler_argument(&self, call: &FunctionCall, index: usize) -> Option<FunctionBody> {
        match call_arguments(call).get(index)? {
            Expression::Function(body) => Some(body.body().clone()),
            Expression::Var(Var::Name(name)) => match self.resolve(&name.token().to_string())? {
                Binding::Function(function) => Some(function.body.as_ref().clone()),
                Binding::Constant(_)
                | Binding::RegistrationAlias(_)
                | Binding::TableAlias(_)
                | Binding::Unknown => None,
            },
            _ => None,
        }
    }

    fn record_network(
        &mut self,
        call: &FunctionCall,
        helpers: HashMap<String, FunctionBody>,
        line: usize,
        column: usize,
    ) {
        if let Some(event_name) = self.event_name(call) {
            self.registrations.push(Registration::Network {
                event_name,
                handler: self.handler_argument(call, 1),
                helpers,
                path: self.branch_path.clone(),
                line,
                column,
            });
        }
    }

    fn record_callback(
        &mut self,
        call: &FunctionCall,
        signature: HandlerSignature,
        helpers: HashMap<String, FunctionBody>,
        line: usize,
        column: usize,
    ) {
        if let Some(event_name) = self.event_name(call) {
            self.registrations.push(Registration::Callback {
                event_name,
                signature,
                handler: self.handler_argument(call, 1),
                helpers,
                line,
                column,
            });
        }
    }

    fn mark_immediately_executed_callback(&mut self, call: &FunctionCall) {
        let Some(target) = event_call_target(call, &|expression| self.static_field_key(expression))
        else {
            return;
        };
        if !matches!(target.as_str(), "CreateThread" | "Citizen.CreateThread")
            || !self.native_target_is_unshadowed(&target)
        {
            return;
        }
        for argument in call_arguments(call) {
            if let Expression::Function(body) = argument {
                self.eager_bodies.insert(body.body() as *const _ as usize);
            }
        }
    }

    fn mark_immediately_invoked_function(&mut self, call: &FunctionCall) {
        let Prefix::Expression(expression) = call.prefix() else {
            return;
        };
        let Expression::Parentheses { expression, .. } = expression.as_ref() else {
            return;
        };
        let Expression::Function(function) = expression.as_ref() else {
            return;
        };
        if matches!(call.suffixes().next(), Some(Suffix::Call(_))) {
            self.eager_bodies
                .insert(function.body() as *const _ as usize);
        }
    }
}

fn registration_alias_for_target(target: &str) -> Option<RegistrationAlias> {
    if target == "AddEventHandler" {
        return Some(RegistrationAlias::Handler);
    }
    REGISTRATION_SPECS.iter().find_map(|spec| match spec {
        RegistrationSpec::Network {
            target: known_target,
        } if *known_target == target => Some(RegistrationAlias::Network),
        RegistrationSpec::Callback {
            target: known_target,
            signature,
        } if *known_target == target => Some(RegistrationAlias::Callback(*signature)),
        RegistrationSpec::Network { .. } | RegistrationSpec::Callback { .. } => None,
    })
}

fn static_value_target(
    expression: &Expression,
    static_key: &impl Fn(&Expression) -> Option<String>,
) -> Option<String> {
    let Expression::Var(variable) = expression else {
        return None;
    };
    let (target, dynamic) = variable_write_target(variable, static_key)?;
    (!dynamic).then_some(target)
}

fn event_call_target(
    call: &FunctionCall,
    static_key: &impl Fn(&Expression) -> Option<String>,
) -> Option<String> {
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
            Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                target.push('.');
                target.push_str(&static_key(expression)?);
            }
            Suffix::Call(_) => return Some(target),
            #[allow(unreachable_patterns)]
            _ => return None,
        }
    }
    None
}

fn variable_write_target(
    variable: &Var,
    static_key: &impl Fn(&Expression) -> Option<String>,
) -> Option<(String, bool)> {
    if let Var::Name(name) = variable {
        return Some((name.token().to_string(), false));
    }
    let Var::Expression(variable) = variable else {
        return None;
    };
    let Prefix::Name(name) = variable.prefix() else {
        return None;
    };
    let mut target = name.token().to_string();
    for suffix in variable.suffixes() {
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                target.push('.');
                target.push_str(&name.token().to_string());
            }
            Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                let Some(key) = static_key(expression) else {
                    return Some((target, true));
                };
                target.push('.');
                target.push_str(&key);
            }
            Suffix::Call(_) => return None,
            #[allow(unreachable_patterns)]
            _ => return None,
        }
    }
    Some((target, false))
}

struct HandlerContext {
    path: PathBuf,
    helpers: HashMap<String, FunctionBody>,
    line: usize,
    column: usize,
}

impl HandlerContext {
    fn new(
        path: PathBuf,
        helpers: HashMap<String, FunctionBody>,
        line: usize,
        column: usize,
    ) -> Self {
        Self {
            path,
            helpers,
            line,
            column,
        }
    }
}

fn build_handler(
    event_name: String,
    kind: HandlerKind,
    body: FunctionBody,
    context: HandlerContext,
) -> Handler {
    build_handler_with_signature(event_name, kind, HandlerSignature::Network, body, context)
}

fn build_handler_with_signature(
    event_name: String,
    kind: HandlerKind,
    signature: HandlerSignature,
    body: FunctionBody,
    context: HandlerContext,
) -> Handler {
    let parameters = body
        .parameters()
        .iter()
        .enumerate()
        .filter_map(|(index, parameter)| match parameter {
            Parameter::Name(name) => Some(HandlerParameter {
                name: name.token().to_string(),
                trust: parameter_trust(signature, index),
            }),
            Parameter::Ellipsis(_) => None,
            #[allow(unreachable_patterns)]
            _ => None,
        })
        .collect();
    Handler {
        event_name,
        kind,
        parameters,
        body,
        helpers: context.helpers,
        path: context.path,
        line: context.line,
        column: context.column,
    }
}

fn parameter_trust(signature: HandlerSignature, index: usize) -> ParameterTrust {
    match (signature, index) {
        (HandlerSignature::OxLibCallback, 0) | (HandlerSignature::QbCoreCallback, 0) => {
            ParameterTrust::TrustedSource
        }
        (HandlerSignature::QbCoreCallback, 1) => ParameterTrust::Callback,
        (HandlerSignature::Network, _)
        | (HandlerSignature::OxLibCallback, _)
        | (HandlerSignature::QbCoreCallback, _) => ParameterTrust::ClientControlled,
    }
}
