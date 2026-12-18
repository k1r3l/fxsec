use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};

use full_moon::{
    ast::{
        Block, Expression, Field, FunctionBody, FunctionCall, LastStmt, NumericFor, Prefix, Suffix,
        TableConstructor, Var,
    },
    node::Node,
    visitors::{Visit, Visitor},
};

use crate::analysis::{
    SourceFile,
    lua::{call_arguments, call_string_argument, constant_string, static_number, static_truth},
};
use crate::policy::{CallbackSpec, CoreObjectSpec};

use super::registration::{
    HandlerSignature, NATIVE_FIELD_PATHS, NATIVE_ROOTS, NETWORK_REGISTRATION_TARGETS,
    RegistrationAlias, registration_alias_for_target,
};
use super::{GlobalFunction, GlobalFunctions};

mod visitor;

const MAX_MODEL_WORK: usize = 10_000;
const MAX_LOCAL_CALL_DEPTH: usize = 16;
pub(super) struct SourceEvents {
    pub(super) path: PathBuf,
    pub(super) registrations: Vec<Registration>,
    pub(super) terminal_arms: Vec<TerminalExit>,
}

#[derive(Clone)]
pub(super) struct TerminalExit {
    pub(super) path: Vec<(usize, usize)>,
    pub(super) end_line: usize,
    pub(super) end_column: usize,
}

pub(super) enum Registration {
    Network {
        event_name: String,
        handler: Option<FunctionBody>,
        helpers: HashMap<String, FunctionBody>,
        core_aliases: HashMap<String, String>,
        local_names: HashSet<String>,
        path: Vec<(usize, usize)>,
        line: usize,
        column: usize,
    },
    Callback {
        event_name: String,
        signature: HandlerSignature,
        handler: Option<FunctionBody>,
        helpers: HashMap<String, FunctionBody>,
        core_aliases: HashMap<String, String>,
        local_names: HashSet<String>,
        line: usize,
        column: usize,
    },
    Handler {
        event_name: String,
        handler: Option<FunctionBody>,
        helpers: HashMap<String, FunctionBody>,
        core_aliases: HashMap<String, String>,
        local_names: HashSet<String>,
        path: Vec<(usize, usize)>,
        line: usize,
        column: usize,
    },
}

#[derive(Default)]
pub(super) struct EventCollector {
    callbacks: Vec<CallbackSpec>,
    core_objects: Vec<CoreObjectSpec>,
    callback_roots: Vec<String>,
    callback_field_paths: Vec<String>,
    path: PathBuf,
    scopes: Vec<HashMap<String, Binding>>,
    scope_ids: Vec<usize>,
    next_scope_id: usize,
    globals: HashMap<String, Binding>,
    /// Global functions declared at file level so far, by name; `None` once
    /// the name is assigned anything else or declared where it may not run.
    global_functions: HashMap<String, Option<GlobalFunction>>,
    /// How many loop bodies enclose the statement being visited.
    loop_depth: usize,
    /// Tables created with a constructor at file level, by module prefix
    /// (see `module_prefix`), whose function fields are followed as helpers.
    module_tables: HashSet<String>,
    /// Module tables reassigned or written with a computed key, whose
    /// functions are no longer known.
    invalid_module_tables: HashSet<String>,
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
    incomplete_path: Option<PathBuf>,
    terminal_arms: Vec<TerminalExit>,
}

struct PendingAssignment {
    bindings: Vec<(String, Binding)>,
    field_writes: Vec<(String, bool)>,
    /// Static field targets assigned a function expression.
    module_functions: Vec<(String, FunctionBody)>,
}

#[derive(Clone, PartialEq)]
enum Binding {
    Constant(String),
    /// `true` or `false`, as a restricted flag held in a local.
    Boolean(bool),
    Function(FunctionBinding),
    RegistrationAlias(RegistrationAlias),
    TableAlias(String),
    /// A table constructor whose keys are all static strings, such as
    /// `{ ['shop:buy'] = function(item) ... end }`, until a field write.
    Table(Vec<(String, Binding)>),
    Unknown,
}

#[derive(Clone, PartialEq)]
struct FunctionBinding {
    body: Box<FunctionBody>,
    captured_names: Vec<HashSet<String>>,
    captured_scope_ids: Vec<usize>,
    captured_scopes: Vec<HashMap<String, Binding>>,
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

pub(super) fn paths_compatible(left: &[(usize, usize)], right: &[(usize, usize)]) -> bool {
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

impl EventCollector {
    pub(super) fn with_contracts(
        callbacks: &[CallbackSpec],
        core_objects: &[CoreObjectSpec],
    ) -> Self {
        let mut roots = HashSet::new();
        let mut paths = HashSet::new();
        for callback in callbacks {
            if let Some(root) = callback.target.split('.').next() {
                roots.insert(root.to_owned());
            }
            let mut prefix = String::new();
            for part in callback.target.split('.') {
                if !prefix.is_empty() {
                    prefix.push('.');
                }
                prefix.push_str(part);
                paths.insert(prefix.clone());
            }
        }
        let mut roots = roots.into_iter().collect::<Vec<_>>();
        roots.sort();
        let mut paths = paths.into_iter().collect::<Vec<_>>();
        paths.sort();
        Self {
            callbacks: callbacks.to_vec(),
            core_objects: core_objects.to_vec(),
            callback_roots: roots,
            callback_field_paths: paths,
            ..Self::default()
        }
    }

    pub(super) fn collect_source(&mut self, source: &SourceFile) -> SourceEvents {
        self.path = source.path().to_path_buf();
        self.top_level_continues = true;
        self.top_level_diverges = false;
        self.visit_ast(source.ast());
        SourceEvents {
            path: source.path().to_path_buf(),
            registrations: std::mem::take(&mut self.registrations),
            terminal_arms: std::mem::take(&mut self.terminal_arms),
        }
    }

    /// The global functions the collected files leave declared, and the
    /// functions of module tables still known.
    pub(super) fn global_functions(&self) -> GlobalFunctions {
        self.global_functions
            .iter()
            .filter(|(name, _)| {
                name.rsplit_once(['.', ':'])
                    .is_none_or(|(prefix, _)| !self.invalid_module_tables.contains(prefix))
            })
            .filter_map(|(name, function)| Some((name.clone(), function.clone()?)))
            .collect()
    }

    /// The name under which the functions of the table `root` are kept: the
    /// root for a global table, or the file and the root for a local one,
    /// since a local table is visible only in its file.
    fn module_prefix(&self, root: &str) -> String {
        if self.scopes.iter().any(|scope| scope.contains_key(root)) {
            module_local_prefix(&self.path, root)
        } else {
            root.to_owned()
        }
    }

    /// Notes that `name` now holds `binding`: a table constructor at file
    /// level starts a module table, and any other value, or a second table,
    /// ends the one the name held.
    fn track_module_table(&mut self, name: &str, binding: &Binding, declares: bool) {
        let prefix = self.module_prefix(name);
        let at_file_level = self.function_continues.is_empty()
            && self.branch_path.is_empty()
            && self.loop_depth == 0;
        if matches!(binding, Binding::Table(_))
            && at_file_level
            && (declares || !self.module_tables.contains(&prefix))
        {
            self.module_tables.insert(prefix.clone());
            self.invalid_module_tables.remove(&prefix);
            let separator = format!("{prefix}.");
            let colon = format!("{prefix}:");
            self.global_functions
                .retain(|key, _| !key.starts_with(&separator) && !key.starts_with(&colon));
            if let Binding::Table(entries) = binding {
                for (field, value) in entries {
                    if let Binding::Function(function) = value {
                        let body = function.body.as_ref().clone();
                        self.record_module_function(&format!("{name}.{field}"), false, Some(&body));
                    }
                }
            }
        } else if self.module_tables.contains(&prefix) {
            self.invalid_module_tables.insert(prefix);
        }
    }

    /// Records the function `body` stored at `target`, `T.f`, or declared as
    /// the method `T:f` when `method`, for a module table `T`. A function
    /// stored where it may not run, or any other value, makes the field
    /// unknown. Deeper paths are not followed.
    fn record_module_function(&mut self, target: &str, method: bool, body: Option<&FunctionBody>) {
        let Some((root, field)) = target.split_once('.') else {
            return;
        };
        let prefix = self.module_prefix(root);
        if field.contains('.') || !self.module_tables.contains(&prefix) {
            return;
        }
        let key = format!("{prefix}{}{field}", if method { ':' } else { '.' });
        let at_file_level = self.function_continues.is_empty()
            && self.branch_path.is_empty()
            && self.loop_depth == 0;
        let function = body.filter(|_| at_file_level).map(|body| GlobalFunction {
            body: body.clone(),
            helpers: self.visible_functions(),
            core_aliases: self.visible_core_aliases(),
            local_names: self.local_names(),
            path: self.path.clone(),
            conditional: false,
            alternatives: Vec::new(),
        });
        // A field is either a function or a method; the other spelling is
        // gone once the field is written.
        let other = format!("{prefix}{}{field}", if method { '.' } else { ':' });
        self.global_functions.insert(other, None);
        self.global_functions.insert(key, function);
    }

    /// Records `exports('Name', function ... end)`, or an export of a local
    /// function, while `exports` is FiveM's. Only an export declared at file
    /// level is sure to exist when an event arrives; a second declaration
    /// of the same name replaces the first.
    fn record_own_export(&mut self, call: &FunctionCall) {
        if self.resolve("exports").is_some() {
            return;
        }
        let arguments = call_arguments(call);
        let (Some(name), Some(value)) = (
            arguments.first().and_then(|name| constant_string(name)),
            arguments.get(1),
        ) else {
            return;
        };
        let body = match value {
            Expression::Function(function) => Some(function.body().clone()),
            Expression::Var(Var::Name(local)) => match self.resolve(&local.token().to_string()) {
                Some(Binding::Function(function)) => Some(function.body.as_ref().clone()),
                _ => None,
            },
            _ => None,
        };
        let at_file_level = self.function_continues.is_empty()
            && self.branch_path.is_empty()
            && self.loop_depth == 0;
        let function = body.filter(|_| at_file_level).map(|body| GlobalFunction {
            body,
            helpers: self.visible_functions(),
            core_aliases: self.visible_core_aliases(),
            local_names: self.local_names(),
            path: self.path.clone(),
            conditional: false,
            alternatives: Vec::new(),
        });
        self.global_functions
            .insert(own_export_key(&name), function);
    }

    /// Notes a write to `root[key]` with a key that is not static.
    fn invalidate_module_table(&mut self, root: &str) {
        let prefix = self.module_prefix(root);
        if self.module_tables.contains(&prefix) {
            self.invalid_module_tables.insert(prefix);
        }
    }

    /// Records `function name(...) ... end` for a name with no visible local.
    /// A declaration at file level, outside any branch, loop or function, is
    /// sure to have run before an event arrives. One in a branch at file
    /// level may not have run, so the name may still hold what it held
    /// before: a native or another value (`conditional`), or an earlier
    /// definition, which the new one joins as an alternative.
    pub(super) fn record_global_function(
        &mut self,
        name: String,
        body: &FunctionBody,
        previous: Option<Option<GlobalFunction>>,
    ) {
        let in_branch = !self.branch_path.is_empty();
        let at_file_level = self.function_continues.is_empty() && self.loop_depth == 0;
        let function = at_file_level.then(|| GlobalFunction {
            body: body.clone(),
            helpers: self.visible_functions(),
            core_aliases: self.visible_core_aliases(),
            local_names: self.local_names(),
            path: self.path.clone(),
            conditional: in_branch,
            alternatives: Vec::new(),
        });
        let function = match (function, previous) {
            (Some(function), Some(Some(mut earlier))) if in_branch => {
                earlier.alternatives.push(function);
                Some(earlier)
            }
            (function, _) => function,
        };
        self.global_functions.insert(name, function);
    }

    /// Every name bound in a visible local scope.
    pub(super) fn local_names(&self) -> HashSet<String> {
        self.scopes
            .iter()
            .flat_map(|scope| scope.keys().cloned())
            .collect()
    }

    pub(super) fn incomplete_path(&self) -> Option<&PathBuf> {
        self.incomplete_path.as_ref()
    }

    fn mark_incomplete(&mut self) {
        self.incomplete_path
            .get_or_insert_with(|| self.path.clone());
    }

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
        self.loop_depth += 1;
        for _ in 0..iterations {
            if !self.is_executing() {
                break;
            }
            if self.work_units >= MAX_MODEL_WORK {
                self.mark_incomplete();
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
        self.loop_depth -= 1;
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
            self.mark_incomplete();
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
        let roots = NATIVE_ROOTS
            .into_iter()
            .map(str::to_owned)
            .chain(self.callback_roots.iter().cloned())
            .collect::<HashSet<_>>();
        for root in roots {
            if continuing
                .iter()
                .any(|state| !state.globals.contains_key(&root))
            {
                self.globals.remove(&root);
            }
        }
        let known_fields = NATIVE_FIELD_PATHS
            .iter()
            .map(|target| (*target).to_owned())
            .chain(self.callback_field_paths.iter().cloned())
            .collect::<HashSet<_>>();
        self.invalidated_native_fields = known_fields
            .into_iter()
            .filter(|target| {
                continuing
                    .iter()
                    .all(|state| field_invalidates_target(&state.invalidated_native_fields, target))
            })
            .collect();
        self.set_current_continues(true);
        self.set_current_diverges(false);
    }

    fn binding_for_expression(&self, expression: &Expression) -> Binding {
        if let Some(value) = constant_string(expression) {
            return Binding::Constant(value);
        }
        if let Expression::Symbol(token) = expression {
            match token.token().to_string().as_str() {
                "true" => return Binding::Boolean(true),
                "false" => return Binding::Boolean(false),
                _ => {}
            }
        }
        if let Expression::Function(body) = expression {
            return Binding::Function(FunctionBinding {
                body: Box::new(body.body().clone()),
                captured_names: self.scope_names(),
                captured_scope_ids: self.scope_ids.clone(),
                captured_scopes: self.scopes.clone(),
            });
        }
        if let Expression::FunctionCall(call) = expression
            && let Some(root) = self.core_object_root(call)
        {
            return Binding::TableAlias(root);
        }
        if let Expression::TableConstructor(table) = expression {
            return self.table_binding(table);
        }
        let Some(target) = static_value_target(expression, &|key| self.static_field_key(key))
        else {
            return Binding::Unknown;
        };
        if let Some(Binding::Constant(value)) = self.resolve(&target) {
            return Binding::Constant(value.clone());
        }
        if let Some(Binding::Boolean(value)) = self.resolve(&target) {
            return Binding::Boolean(*value);
        }
        if let Some(Binding::RegistrationAlias(alias)) = self.resolve(&target) {
            return Binding::RegistrationAlias(*alias);
        }
        if let Some(Binding::TableAlias(alias)) = self.resolve(&target) {
            return Binding::TableAlias(alias.clone());
        }
        if self
            .callbacks
            .iter()
            .any(|callback| callback.target.starts_with(&format!("{target}.")))
            && self.native_target_is_unshadowed(&target)
        {
            return Binding::TableAlias(target);
        }
        if let Some(canonical) = self.canonical_native_target(&target)
            && self.native_target_is_unshadowed(&canonical)
            && let Some(alias) = registration_alias_for_target(&canonical, &self.callbacks)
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
            self.mark_incomplete();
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

    /// The entries of a table constructor with static string keys, or
    /// `Unknown` for an empty table or one with a positional or computed key.
    fn table_binding(&self, table: &TableConstructor) -> Binding {
        let mut entries = Vec::new();
        for field in table.fields() {
            let (key, value) = match field {
                Field::NameKey { key, value, .. } => (key.token().to_string(), value),
                Field::ExpressionKey { key, value, .. } => {
                    let Some(key) = self.static_field_key(key) else {
                        return Binding::Unknown;
                    };
                    (key, value)
                }
                _ => return Binding::Unknown,
            };
            entries.push((key, self.binding_for_expression(value)));
        }
        Binding::Table(entries)
    }

    /// The entries `for key, value in pairs(table)` visits, when `table`
    /// names a known table and `pairs` is Lua's.
    fn pairs_loop_entries(&self, expressions: &[&Expression]) -> Option<Vec<(String, Binding)>> {
        let [Expression::FunctionCall(call)] = expressions else {
            return None;
        };
        let Prefix::Name(name) = call.prefix() else {
            return None;
        };
        if name.token().to_string() != "pairs" || self.resolve("pairs").is_some() {
            return None;
        }
        let [Expression::Var(Var::Name(table))] = call_arguments(call)[..] else {
            return None;
        };
        match self.resolve(&table.token().to_string())? {
            Binding::Table(entries) => Some(entries.clone()),
            _ => None,
        }
    }

    /// Visits a loop body once per known table entry, with the loop names
    /// bound to the entry's key and value, in place of one visit with
    /// unknown names. The table may be empty at run time only through
    /// writes, which make it unknown, so the body is still optional.
    fn visit_table_loop_body(
        &mut self,
        block: &Block,
        names: &[String],
        entries: Vec<(String, Binding)>,
    ) {
        let baseline = self.branch_state();
        self.loop_depth += 1;
        for (key, value) in entries {
            if !self.is_executing() {
                break;
            }
            if self.work_units >= MAX_MODEL_WORK {
                self.mark_incomplete();
                break;
            }
            self.push_scope();
            for (name, binding) in names.iter().zip(
                [Binding::Constant(key), value]
                    .into_iter()
                    .chain(std::iter::repeat(Binding::Unknown)),
            ) {
                self.bind_current(name.clone(), binding);
            }
            block.visit(self);
            self.refresh_closed_captures();
            let _ = self.scopes.pop();
            let _ = self.scope_ids.pop();
        }
        self.loop_depth -= 1;
        let after_iterations = self.branch_state();
        self.merge_branch_states(vec![baseline, after_iterations]);
    }

    /// A write to a field of a known table makes its entries unknown.
    fn forget_table_entries(&mut self, target: &str) {
        let root = target.split(['.', '[']).next().unwrap_or(target);
        if let Some(binding @ Binding::Table(_)) = self.resolve_mut(root) {
            *binding = Binding::Unknown;
        }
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
            self.global_functions.insert(name.clone(), None);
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
        self.root_holds_native(root)
            && !field_invalidates_target(&self.invalidated_native_fields, target)
    }

    /// Whether a name still refers to the native table of the same name: it
    /// is not bound, or it is bound to an alias of that same table, as in
    /// `local QBCore = exports['qb-core']:GetCoreObject()`.
    fn root_holds_native(&self, root: &str) -> bool {
        match self.resolve(root) {
            None => true,
            Some(Binding::TableAlias(table)) => table == root,
            Some(_) => false,
        }
    }

    /// The framework root returned by a call to a configured core object
    /// factory, when the call is not followed by further indexing.
    fn core_object_root(&self, call: &FunctionCall) -> Option<String> {
        let target = factory_call_target(call, &|key| self.static_field_key(key))?;
        let root = target.split('.').next()?;
        if self.resolve(root).is_some() {
            return None;
        }
        self.core_objects
            .iter()
            .find(|core| core.source.factory() == Some(target.as_str()))
            .map(|core| core.root.clone())
    }

    /// Runs the callback of `TriggerEvent(<event>, function(obj) ... end)`
    /// for a configured core object event immediately, with its first
    /// parameter bound to the framework root, as the framework's local
    /// handler does synchronously.
    fn mark_core_object_event_callback(&mut self, call: &FunctionCall) {
        let Some(target) = event_call_target(call, &|expression| self.static_field_key(expression))
        else {
            return;
        };
        if target != "TriggerEvent" || !self.native_target_is_unshadowed(&target) {
            return;
        }
        let Some(event) = self.event_name(call) else {
            return;
        };
        let Some(root) = self
            .core_objects
            .iter()
            .find(|core| core.source.event() == Some(event.as_str()))
            .map(|core| core.root.clone())
        else {
            return;
        };
        if let Some(Expression::Function(function)) = call_arguments(call).get(1) {
            let key = function.body() as *const _ as usize;
            self.eager_bodies.insert(key);
            self.call_bindings
                .insert(key, vec![Binding::TableAlias(root)]);
        }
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
        if !self.root_holds_native(target.split('.').next().unwrap_or(&target)) {
            return;
        }
        let is_known_target = NETWORK_REGISTRATION_TARGETS.iter().any(|known_target| {
            *known_target == target || known_target.starts_with(&format!("{target}."))
        }) || self.callbacks.iter().any(|callback| {
            callback.target == target || callback.target.starts_with(&format!("{target}."))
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
                let roots = self
                    .callback_roots
                    .iter()
                    .cloned()
                    .chain(["Citizen", "CreateThread"].into_iter().map(str::to_owned))
                    .collect::<HashSet<_>>();
                for root in roots {
                    self.invalidated_native_fields.insert(root);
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
                    | Binding::Boolean(_)
                    | Binding::RegistrationAlias(_)
                    | Binding::TableAlias(_)
                    | Binding::Table(_)
                    | Binding::Unknown => {
                        functions.remove(name);
                    }
                }
            }
        }
        functions
    }

    /// Names visible at this point that hold a framework table under
    /// another name, such as `Core` after
    /// `local Core = exports['qb-core']:GetCoreObject()`, mapped to the
    /// table's canonical path.
    fn visible_core_aliases(&self) -> HashMap<String, String> {
        let mut aliases = HashMap::new();
        for scope in std::iter::once(&self.globals).chain(&self.scopes) {
            for (name, binding) in scope {
                match binding {
                    Binding::TableAlias(table) if table != name => {
                        aliases.insert(name.clone(), table.clone());
                    }
                    _ => {
                        aliases.remove(name);
                    }
                }
            }
        }
        aliases
    }

    fn event_name(&self, call: &FunctionCall) -> Option<String> {
        call_string_argument(call, 0).or_else(|| {
            let expression = call_arguments(call).into_iter().next()?;
            let Expression::Var(Var::Name(name)) = expression else {
                return None;
            };
            match self.resolve(&name.token().to_string())? {
                Binding::Constant(value) => Some(value.clone()),
                Binding::Boolean(_)
                | Binding::Function(_)
                | Binding::RegistrationAlias(_)
                | Binding::TableAlias(_)
                | Binding::Table(_)
                | Binding::Unknown => None,
            }
        })
    }

    /// The event a registration names: its static name, or, for a name
    /// built at runtime such as `resourceName .. ':pay'`, a key made from
    /// the expression's text. A dynamic key never equals a static name, and
    /// registrations spelled with the same expression share it, so
    /// `AddEventHandler(name, fn)` still links to `RegisterNetEvent(name)`.
    pub(super) fn registration_event(&self, call: &FunctionCall) -> Option<String> {
        self.event_name(call).or_else(|| {
            let expression = call_arguments(call).into_iter().next()?;
            let text = expression
                .to_string()
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            Some(format!("<dynamic {text}>"))
        })
    }

    fn handler_argument(&self, call: &FunctionCall, index: usize) -> Option<FunctionBody> {
        match call_arguments(call).get(index)? {
            Expression::Function(body) => Some(body.body().clone()),
            Expression::Var(Var::Name(name)) => match self.resolve(&name.token().to_string())? {
                Binding::Function(function) => Some(function.body.as_ref().clone()),
                Binding::Constant(_)
                | Binding::Boolean(_)
                | Binding::RegistrationAlias(_)
                | Binding::TableAlias(_)
                | Binding::Table(_)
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
        if let Some(event_name) = self.registration_event(call) {
            self.registrations.push(Registration::Network {
                event_name,
                handler: self.handler_argument(call, 1),
                helpers,
                core_aliases: self.visible_core_aliases(),
                local_names: self.local_names(),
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
        if let Some(event_name) = self.registration_event(call) {
            self.registrations.push(Registration::Callback {
                event_name,
                signature,
                handler: self.handler_argument(call, 1),
                helpers,
                core_aliases: self.visible_core_aliases(),
                local_names: self.local_names(),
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

/// The dotted target of a call that ends the expression, including the
/// method name of a `:` call and static bracket keys.
fn factory_call_target(
    call: &FunctionCall,
    static_key: &impl Fn(&Expression) -> Option<String>,
) -> Option<String> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut target = name.token().to_string();
    let mut suffixes = call.suffixes().peekable();
    while let Some(suffix) = suffixes.next() {
        let last = suffixes.peek().is_none();
        match suffix {
            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                target.push('.');
                target.push_str(&name.token().to_string());
            }
            Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                target.push('.');
                target.push_str(&static_key(expression)?);
            }
            Suffix::Call(full_moon::ast::Call::AnonymousCall(_)) if last => return Some(target),
            Suffix::Call(full_moon::ast::Call::MethodCall(method)) if last => {
                target.push('.');
                target.push_str(&method.name().token().to_string());
                return Some(target);
            }
            _ => return None,
        }
    }
    None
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
            _ => return None,
        }
    }
    None
}

/// The key under which an export of the resource is kept among its global
/// functions; no Lua name can take it.
pub(crate) fn own_export_key(name: &str) -> String {
    format!("\u{0}export {name}")
}

/// The module prefix of the file-local table `root` of `path`.
pub(crate) fn module_local_prefix(path: &std::path::Path, root: &str) -> String {
    format!("{}\u{0}{root}", path.display())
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
            _ => return None,
        }
    }
    Some((target, false))
}
