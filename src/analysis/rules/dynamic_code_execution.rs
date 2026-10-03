use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

mod protected_call;
mod risk;

use full_moon::{
    ast::{
        Assignment, BinOp, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall,
        FunctionDeclaration, GenericFor, If, LocalAssignment, LocalFunction, NumericFor, Parameter,
        Prefix, Repeat, Suffix, Var, VarExpression, While,
    },
    node::Node,
    tokenizer::TokenType,
    visitors::Visitor,
};

use crate::analysis::{Finding, Location, Resource, Rule, RuleMetadata, Severity};

const RULE_ID: &str = "FXSEC001";
const MAX_CONSTANT_STRING_BYTES: usize = 256;
const MAX_CONSTANT_EXPRESSION_DEPTH: usize = 64;

pub struct DynamicCodeExecutionRule;

impl Rule for DynamicCodeExecutionRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: RULE_ID,
            slug: "dynamic-code-execution",
            title: "Dynamic Lua code execution",
            description: "Detects dynamic Lua compilation and operating-system command execution through load, loadstring, dofile, os.execute, io.popen, aliases, protected calls, and global environment lookups.",
            severity: "low-critical",
        }
    }

    fn analyze(&self, resource: &Resource) -> Vec<Finding> {
        resource
            .files()
            .iter()
            .flat_map(|file| self.analyze_file(file.path(), file.ast()))
            .collect()
    }
}

impl DynamicCodeExecutionRule {
    fn analyze_file(&self, path: &Path, ast: &full_moon::ast::Ast) -> Vec<Finding> {
        let mut visitor = DynamicCodeExecutionVisitor {
            path,
            findings: Vec::new(),
            resolver: BuiltinResolver::default(),
            branch_depth: 0,
            suppressed_escape_positions: HashSet::new(),
            reported_protected_calls: HashSet::new(),
            http_callback_bodies: HashSet::new(),
        };
        visitor.visit_ast(ast);
        visitor.findings
    }
}

struct DynamicCodeExecutionVisitor<'a> {
    path: &'a Path,
    findings: Vec<Finding>,
    resolver: BuiltinResolver,
    branch_depth: usize,
    suppressed_escape_positions: HashSet<(usize, usize)>,
    reported_protected_calls: HashSet<(usize, usize)>,
    http_callback_bodies: HashSet<usize>,
}

impl Visitor for DynamicCodeExecutionVisitor<'_> {
    fn visit_block(&mut self, _: &full_moon::ast::Block) {
        self.resolver.enter_scope(self.branch_depth > 0);
    }

    fn visit_block_end(&mut self, _: &full_moon::ast::Block) {
        self.resolver.exit_scope();
    }

    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        self.suppress_alias_expressions(assignment.expressions().iter());
        self.report_protected_call(assignment.expressions().iter().next());
        self.resolver.bind_locals(assignment);
    }

    fn visit_local_function(&mut self, function: &LocalFunction) {
        self.resolver.shadow(function.name().token().to_string());
    }

    fn visit_function_declaration(&mut self, function: &FunctionDeclaration) {
        let names = function.name().names();
        if names.len() == 1
            && function.name().method_name().is_none()
            && let Some(name) = names.iter().next()
        {
            self.resolver.shadow_global(name.token().to_string());
        }
    }

    fn visit_function_body(&mut self, body: &FunctionBody) {
        self.branch_depth += 1;
        let is_http_callback = self
            .http_callback_bodies
            .contains(&(body as *const _ as usize));
        self.resolver.enter_scope(false);
        for (index, parameter) in body.parameters().iter().enumerate() {
            if let Parameter::Name(name) = parameter {
                if is_http_callback && index == 1 {
                    self.resolver.bind_http_response(name.token().to_string());
                } else {
                    self.resolver.shadow(name.token().to_string());
                }
            }
        }
    }

    fn visit_function_body_end(&mut self, _: &FunctionBody) {
        self.resolver.exit_scope();
        self.branch_depth = self.branch_depth.saturating_sub(1);
    }

    fn visit_generic_for(&mut self, generic_for: &GenericFor) {
        self.branch_depth += 1;
        self.resolver.enter_scope(true);
        for name in generic_for.names().iter() {
            self.resolver.shadow(name.token().to_string());
        }
    }

    fn visit_generic_for_end(&mut self, _: &GenericFor) {
        self.resolver.exit_scope();
        self.branch_depth = self.branch_depth.saturating_sub(1);
    }

    fn visit_numeric_for(&mut self, numeric_for: &NumericFor) {
        self.branch_depth += 1;
        self.resolver.enter_scope(true);
        self.resolver
            .shadow(numeric_for.index_variable().token().to_string());
    }

    fn visit_numeric_for_end(&mut self, _: &NumericFor) {
        self.resolver.exit_scope();
        self.branch_depth = self.branch_depth.saturating_sub(1);
    }

    fn visit_if(&mut self, statement: &If) {
        self.branch_depth += 1;
        self.suppress_non_escaping_references(statement.condition());
    }

    fn visit_if_end(&mut self, _: &If) {
        self.branch_depth = self.branch_depth.saturating_sub(1);
    }

    fn visit_repeat(&mut self, _: &Repeat) {
        self.branch_depth += 1;
    }

    fn visit_repeat_end(&mut self, _: &Repeat) {
        self.branch_depth = self.branch_depth.saturating_sub(1);
    }

    fn visit_while(&mut self, _: &While) {
        self.branch_depth += 1;
    }

    fn visit_while_end(&mut self, _: &While) {
        self.branch_depth = self.branch_depth.saturating_sub(1);
    }

    fn visit_assignment(&mut self, assignment: &Assignment) {
        self.suppress_alias_expressions(assignment.expressions().iter());
        self.resolver.assign(assignment);
    }

    fn visit_expression(&mut self, expression: &Expression) {
        let Some(Binding::Builtin(builtin) | Binding::MaybeBuiltin(builtin)) =
            self.resolver.resolve_expression(expression)
        else {
            return;
        };

        let position = expression.start_position().unwrap_or_default();
        if self
            .suppressed_escape_positions
            .contains(&(position.line(), position.character()))
        {
            return;
        }
        self.findings.push(Finding {
            rule_id: RULE_ID,
            severity: if builtin.obfuscated {
                Severity::Critical
            } else {
                Severity::Medium
            },
            message: format!(
                "Builtin `{}` escapes as a first-class value. Review downstream invocation and source trust boundaries.",
                builtin.name()
            ),
            location: Location {
                path: self.path.to_path_buf(),
                line: position.line(),
                column: position.character(),
                end_line: None,
                end_column: None,
            },
        });
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        self.record_http_callback(call);
        if static_call_target(call).as_deref() == Some("type")
            && let Some(FunctionArgs::Parentheses { arguments, .. }) = first_call_arguments(call)
        {
            for argument in arguments.iter() {
                self.suppress_non_escaping_references(argument);
            }
        }
        if let Some((builtin, protected_call, callback)) =
            self.resolver.protected_call_from_call(call)
        {
            self.report_protected_call_call(builtin, protected_call, callback);
            return;
        }
        let Some(builtin) = self.resolver.resolve_call(call) else {
            if self.resolver.is_unknown_environment_invocation(call) {
                let position = call.start_position().unwrap_or_default();
                self.findings.push(Finding {
                    rule_id: RULE_ID,
                    severity: Severity::High,
                    message: "Dynamic `_G` or `_ENV` lookup is invoked. Review the runtime key and supplied source for concealed code execution.".to_owned(),
                    location: Location {
                        path: self.path.to_path_buf(),
                        line: position.line(),
                        column: position.character(),
                        end_line: None,
                        end_column: None,
                    },
                });
            }
            return;
        };

        let position = call.start_position().unwrap_or_default();
        let risk = if self.resolver.is_http_response_source(call) {
            risk::DynamicExecutionRisk::RemoteHttp
        } else {
            risk::classify(call)
        };
        self.findings.push(Finding {
            rule_id: RULE_ID,
            severity: if builtin.obfuscated {
                Severity::Critical
            } else if builtin.possible {
                risk.severity()
                    .max(builtin.minimum_severity())
                    .max(Severity::Medium)
            } else {
                risk.severity()
                    .max(builtin.minimum_severity())
                    .max(if builtin.indirect {
                        Severity::Medium
                    } else {
                        Severity::Info
                    })
            },
            message: if builtin.obfuscated {
                obfuscated_global_lookup_message(builtin)
            } else if builtin.possible {
                possible_dynamic_execution_message(builtin)
            } else {
                dynamic_execution_message(builtin, risk, builtin.indirect)
            },
            location: Location {
                path: self.path.to_path_buf(),
                line: position.line(),
                column: position.character(),
                end_line: None,
                end_column: None,
            },
        });
    }
}

impl DynamicCodeExecutionVisitor<'_> {
    fn record_http_callback(&mut self, call: &FunctionCall) {
        if static_call_target(call).as_deref() != Some("PerformHttpRequest") {
            return;
        }
        let Some(FunctionArgs::Parentheses { arguments, .. }) = first_call_arguments(call) else {
            return;
        };
        let Some(Expression::Function(callback)) = arguments.iter().nth(1) else {
            return;
        };
        self.http_callback_bodies
            .insert(callback.body() as *const _ as usize);
    }

    fn suppress_alias_expressions<'a>(
        &mut self,
        expressions: impl Iterator<Item = &'a Expression>,
    ) {
        for expression in expressions {
            self.suppress_non_escaping_references(expression);
        }
    }

    fn suppress_non_escaping_references(&mut self, expression: &Expression) {
        if matches!(
            self.resolver.resolve_expression(expression),
            Some(Binding::Builtin(_) | Binding::MaybeBuiltin(_))
        ) {
            let position = expression.start_position().unwrap_or_default();
            self.suppressed_escape_positions
                .insert((position.line(), position.character()));
        }

        match expression {
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.suppress_non_escaping_references(lhs);
                self.suppress_non_escaping_references(rhs);
            }
            Expression::Parentheses { expression, .. } => {
                self.suppress_non_escaping_references(expression);
            }
            _ => {}
        }
    }

    fn report_protected_call(&mut self, expression: Option<&Expression>) {
        let Some((builtin, call, callback)) =
            expression.and_then(|value| self.resolver.protected_call(value))
        else {
            return;
        };
        self.report_protected_call_call(builtin, call, callback);
    }

    fn report_protected_call_call(
        &mut self,
        builtin: BuiltinReference,
        call: &FunctionCall,
        callback: &Expression,
    ) {
        let position = call.start_position().unwrap_or_default();
        if !self
            .reported_protected_calls
            .insert((position.line(), position.character()))
        {
            return;
        }
        self.suppress_non_escaping_references(callback);
        self.findings.push(Finding {
            rule_id: RULE_ID,
            severity: if builtin.obfuscated {
                Severity::Critical
            } else {
                builtin.minimum_severity().max(Severity::Medium)
            },
            message: format!(
                "Protected call invokes builtin `{}` to perform {}. Review the origin and trust boundary of the supplied input.",
                builtin.name(),
                builtin.action()
            ),
            location: Location {
                path: self.path.to_path_buf(),
                line: position.line(),
                column: position.character(),
                end_line: None,
                end_column: None,
            },
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DynamicBuiltin {
    Load,
    LoadString,
    DoFile,
    OsExecute,
    IoPopen,
}

impl DynamicBuiltin {
    fn name(self) -> &'static str {
        match self {
            Self::Load => "load",
            Self::LoadString => "loadstring",
            Self::DoFile => "dofile",
            Self::OsExecute => "os.execute",
            Self::IoPopen => "io.popen",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Load | Self::LoadString | Self::DoFile => "dynamic Lua code compilation",
            Self::OsExecute | Self::IoPopen => "operating-system command execution",
        }
    }

    fn minimum_severity(self) -> Severity {
        match self {
            Self::Load | Self::LoadString | Self::DoFile => Severity::Info,
            Self::OsExecute | Self::IoPopen => Severity::High,
        }
    }

    fn concealment_action(self) -> &'static str {
        match self {
            Self::Load | Self::LoadString | Self::DoFile => "dynamic Lua code execution",
            Self::OsExecute | Self::IoPopen => "operating-system command execution",
        }
    }
}

fn dynamic_builtin(target: &str) -> Option<DynamicBuiltin> {
    match target {
        "load" => Some(DynamicBuiltin::Load),
        "loadstring" => Some(DynamicBuiltin::LoadString),
        "dofile" => Some(DynamicBuiltin::DoFile),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuiltinNamespace {
    Os,
    Io,
}

fn builtin_namespace(name: &str) -> Option<BuiltinNamespace> {
    match name {
        "os" => Some(BuiltinNamespace::Os),
        "io" => Some(BuiltinNamespace::Io),
        _ => None,
    }
}

fn namespace_builtin(namespace: BuiltinNamespace, key: &str) -> Option<DynamicBuiltin> {
    match (namespace, key) {
        (BuiltinNamespace::Os, "execute") => Some(DynamicBuiltin::OsExecute),
        (BuiltinNamespace::Io, "popen") => Some(DynamicBuiltin::IoPopen),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
struct BuiltinReference {
    builtin: DynamicBuiltin,
    obfuscated: bool,
    possible: bool,
    indirect: bool,
}

impl BuiltinReference {
    fn name(self) -> &'static str {
        self.builtin.name()
    }

    fn action(self) -> &'static str {
        self.builtin.action()
    }

    fn minimum_severity(self) -> Severity {
        self.builtin.minimum_severity()
    }

    fn concealment_action(self) -> &'static str {
        self.builtin.concealment_action()
    }
}

#[derive(Clone, Debug)]
enum Binding {
    Builtin(BuiltinReference),
    MaybeBuiltin(BuiltinReference),
    Constant(ConstantString),
    HttpResponse,
    Environment,
    MaybeEnvironment,
    Namespace(BuiltinNamespace),
    Shadow,
}

impl Binding {
    fn as_builtin(&self) -> Option<BuiltinReference> {
        match self {
            Self::Builtin(reference) | Self::MaybeBuiltin(reference) => Some(*reference),
            Self::Constant(_)
            | Self::HttpResponse
            | Self::Environment
            | Self::MaybeEnvironment
            | Self::Namespace(_)
            | Self::Shadow => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct ConstantString {
    pub(super) value: String,
    pub(super) obfuscated: bool,
}

#[derive(Default)]
struct BuiltinResolver {
    scopes: Vec<Scope>,
}

#[derive(Default)]
struct Scope {
    bindings: HashMap<String, Binding>,
    branch: bool,
    deferred_writes: HashMap<String, Binding>,
}

impl BuiltinResolver {
    fn enter_scope(&mut self, branch: bool) {
        self.scopes.push(Scope {
            branch,
            ..Scope::default()
        });
    }

    fn exit_scope(&mut self) {
        let Some(scope) = self.scopes.pop() else {
            return;
        };
        if !scope.branch {
            return;
        }

        for (name, write) in scope.deferred_writes {
            self.merge_deferred_write(name, write);
        }
    }

    fn bind_locals(&mut self, assignment: &LocalAssignment) {
        let protected_result = (assignment.names().len() >= 2
            && assignment.expressions().len() == 1)
            .then(|| assignment.expressions().iter().next())
            .flatten()
            .and_then(|expression| self.protected_call_result(expression));

        if protected_result.is_some() {
            let mut names = assignment.names().iter();
            let Some(status_name) = names.next() else {
                return;
            };
            let Some(result_name) = names.next() else {
                return;
            };
            self.bind(status_name.token().to_string(), None);
            self.bind(result_name.token().to_string(), None);
            for name in names {
                self.bind(name.token().to_string(), None);
            }
            return;
        }

        let values = assignment
            .expressions()
            .iter()
            .map(|expression| self.resolve_expression(expression))
            .collect::<Vec<_>>();

        for (index, name) in assignment.names().iter().enumerate() {
            self.bind(
                name.token().to_string(),
                values.get(index).cloned().flatten(),
            );
        }
    }

    fn assign(&mut self, assignment: &Assignment) {
        let values = assignment
            .expressions()
            .iter()
            .map(|expression| self.resolve_expression(expression))
            .collect::<Vec<_>>();

        for (index, variable) in assignment.variables().iter().enumerate() {
            if let Var::Name(name) = variable {
                self.reassign(
                    name.token().to_string(),
                    values.get(index).cloned().flatten(),
                );
            }
        }
    }

    fn shadow(&mut self, name: String) {
        self.bind(name, None);
    }

    fn bind(&mut self, name: String, value: Option<Binding>) {
        if let Some(scope) = self.scopes.last_mut() {
            let value = value.map(mark_indirect_binding);
            scope
                .bindings
                .insert(name, value.unwrap_or(Binding::Shadow));
        }
    }

    fn bind_http_response(&mut self, name: String) {
        self.bind(name, Some(Binding::HttpResponse));
    }

    fn reassign(&mut self, name: String, value: Option<Binding>) {
        let binding = value.unwrap_or(Binding::Shadow);
        let Some(index) = self
            .scopes
            .iter()
            .rposition(|scope| scope.bindings.contains_key(&name))
        else {
            if let Some(root) = self.scopes.first_mut() {
                root.bindings.insert(name, binding);
            }
            return;
        };

        if index == self.scopes.len() - 1 || !self.scopes.last().is_some_and(|scope| scope.branch) {
            self.scopes[index].bindings.insert(name, binding);
        } else if let Some(scope) = self.scopes.last_mut() {
            merge_binding_entry(&mut scope.deferred_writes, name, binding);
        }
    }

    fn merge_deferred_write(&mut self, name: String, write: Binding) {
        let Some(index) = self
            .scopes
            .iter()
            .rposition(|scope| scope.bindings.contains_key(&name))
        else {
            if let Some(parent) = self.scopes.last_mut() {
                merge_binding_entry(&mut parent.deferred_writes, name, write);
            }
            return;
        };

        if self.scopes[index].branch {
            merge_binding_entry(&mut self.scopes[index].deferred_writes, name, write);
        } else if let Some(current) = self.scopes[index].bindings.get(&name).cloned() {
            self.scopes[index]
                .bindings
                .insert(name, merge_bindings(current, write));
        }
    }

    fn shadow_global(&mut self, name: String) {
        if let Some(root) = self.scopes.first_mut() {
            root.bindings.insert(name, Binding::Shadow);
        }
    }

    fn resolve_call(&self, call: &FunctionCall) -> Option<BuiltinReference> {
        if let Some(value) = self.resolve_rawget(call) {
            let mut invoked_rawget = false;
            for suffix in call.suffixes() {
                if matches!(suffix, Suffix::Call(_)) {
                    if invoked_rawget {
                        return value.as_builtin();
                    }
                    invoked_rawget = true;
                }
            }
            return None;
        }

        let mut value = self.resolve_prefix(call.prefix())?;

        for suffix in call.suffixes() {
            match suffix {
                Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                    value = self.resolve_index(value, name.token().to_string(), false)?;
                }
                Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                    let keys = self.resolve_constant_candidates(expression)?;
                    value = self.resolve_index_candidates(value, keys)?;
                }
                Suffix::Call(_) => {
                    return value.as_builtin();
                }
                #[allow(unreachable_patterns)]
                _ => return None,
            }
        }
        None
    }

    fn resolve_expression(&self, expression: &Expression) -> Option<Binding> {
        if let Some(value) = constant_string(expression) {
            return Some(Binding::Constant(value));
        }
        match expression {
            Expression::BinaryOperator {
                lhs,
                binop: BinOp::And(_) | BinOp::Or(_),
                rhs,
            } => {
                merge_optional_bindings(self.resolve_expression(lhs), self.resolve_expression(rhs))
            }
            Expression::Var(Var::Name(name)) => self.resolve_name(&name.token().to_string()),
            Expression::Var(Var::Expression(variable)) => self.resolve_variable(variable),
            Expression::FunctionCall(call) => self.resolve_rawget(call),
            Expression::Parentheses { expression, .. } => self.resolve_expression(expression),
            _ => None,
        }
    }

    fn resolve_variable(&self, variable: &VarExpression) -> Option<Binding> {
        let mut value = self.resolve_prefix(variable.prefix())?;
        for suffix in variable.suffixes() {
            match suffix {
                Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                    value = self.resolve_index(value, name.token().to_string(), false)?;
                }
                Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                    let keys = self.resolve_constant_candidates(expression)?;
                    value = self.resolve_index_candidates(value, keys)?;
                }
                Suffix::Call(_) => return None,
                #[allow(unreachable_patterns)]
                _ => return None,
            }
        }
        Some(value)
    }

    fn resolve_prefix(&self, prefix: &Prefix) -> Option<Binding> {
        match prefix {
            Prefix::Name(name) => self.resolve_name(&name.token().to_string()),
            Prefix::Expression(expression) => self.resolve_expression(expression),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    fn resolve_name(&self, name: &str) -> Option<Binding> {
        for scope in self.scopes.iter().rev() {
            if let Some(binding) = scope.deferred_writes.get(name) {
                return match binding {
                    Binding::Shadow => None,
                    known => Some(known.clone()),
                };
            }
            if let Some(binding) = scope.bindings.get(name) {
                return match binding {
                    Binding::Shadow => None,
                    known => Some(known.clone()),
                };
            }
        }

        if let Some(builtin) = dynamic_builtin(name) {
            return Some(Binding::Builtin(BuiltinReference {
                builtin,
                obfuscated: false,
                possible: false,
                indirect: false,
            }));
        }
        if matches!(name, "_G" | "_ENV") {
            return Some(Binding::Environment);
        }
        if let Some(namespace) = builtin_namespace(name) {
            return Some(Binding::Namespace(namespace));
        }
        None
    }

    fn is_shadowed(&self, name: &str) -> bool {
        self.scopes
            .iter()
            .rev()
            .any(|scope| scope.bindings.contains_key(name))
    }

    fn resolve_index(&self, value: Binding, key: String, obfuscated: bool) -> Option<Binding> {
        match value {
            Binding::Environment => dynamic_builtin(&key)
                .map(|builtin| {
                    Binding::Builtin(BuiltinReference {
                        builtin,
                        obfuscated,
                        possible: false,
                        indirect: true,
                    })
                })
                .or_else(|| builtin_namespace(&key).map(Binding::Namespace)),
            Binding::MaybeEnvironment => dynamic_builtin(&key).map(|builtin| {
                Binding::MaybeBuiltin(BuiltinReference {
                    builtin,
                    obfuscated,
                    possible: true,
                    indirect: true,
                })
            }),
            Binding::Namespace(namespace) => namespace_builtin(namespace, &key).map(|builtin| {
                Binding::Builtin(BuiltinReference {
                    builtin,
                    obfuscated,
                    possible: false,
                    indirect: true,
                })
            }),
            Binding::Builtin(_)
            | Binding::MaybeBuiltin(_)
            | Binding::Constant(_)
            | Binding::HttpResponse
            | Binding::Shadow => None,
        }
    }

    fn resolve_index_candidates(
        &self,
        value: Binding,
        keys: Vec<ConstantString>,
    ) -> Option<Binding> {
        let possible_key = keys.len() > 1;
        let mut resolved = keys
            .into_iter()
            .filter_map(|key| self.resolve_index(value.clone(), key.value, key.obfuscated));
        let first = resolved.next()?;
        let has_multiple_targets = resolved.next().is_some();

        match first {
            Binding::Builtin(reference) | Binding::MaybeBuiltin(reference)
                if possible_key || has_multiple_targets =>
            {
                Some(Binding::MaybeBuiltin(BuiltinReference {
                    possible: true,
                    ..reference
                }))
            }
            other => Some(other),
        }
    }

    fn resolve_rawget(&self, call: &FunctionCall) -> Option<Binding> {
        if static_call_target(call).as_deref() != Some("rawget") {
            return None;
        }
        let FunctionArgs::Parentheses { arguments, .. } = first_call_arguments(call)? else {
            return None;
        };
        let environment = self.resolve_expression(arguments.iter().next()?)?;
        let keys = self.resolve_constant_candidates(arguments.iter().nth(1)?)?;
        self.resolve_index_candidates(environment, keys)
    }

    fn protected_call_result(&self, expression: &Expression) -> Option<BuiltinReference> {
        self.protected_call(expression)
            .map(|(reference, _, _)| reference)
    }

    fn protected_call<'a>(
        &self,
        expression: &'a Expression,
    ) -> Option<(BuiltinReference, &'a FunctionCall, &'a Expression)> {
        let Expression::FunctionCall(call) = expression else {
            return None;
        };
        self.protected_call_from_call(call)
    }

    fn protected_call_from_call<'a>(
        &self,
        call: &'a FunctionCall,
    ) -> Option<(BuiltinReference, &'a FunctionCall, &'a Expression)> {
        let (helper, callback) = protected_call::callback_argument(call)?;
        if self.is_shadowed(helper) {
            return None;
        }
        self.resolve_expression(callback)?
            .as_builtin()
            .map(|reference| (reference, call, callback))
    }

    fn is_unknown_environment_invocation(&self, call: &FunctionCall) -> bool {
        let Some(Binding::Environment | Binding::MaybeEnvironment) =
            self.resolve_prefix(call.prefix())
        else {
            return false;
        };
        let mut indexed_with_unknown_key = false;
        for suffix in call.suffixes() {
            match suffix {
                Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                    indexed_with_unknown_key = self.resolve_constant_string(expression).is_none();
                }
                Suffix::Index(_) => return false,
                Suffix::Call(_) => return indexed_with_unknown_key,
                #[allow(unreachable_patterns)]
                _ => return false,
            }
        }
        false
    }

    fn is_http_response_source(&self, call: &FunctionCall) -> bool {
        let Some(FunctionArgs::Parentheses { arguments, .. }) = first_call_arguments(call) else {
            return false;
        };
        matches!(
            arguments
                .iter()
                .next()
                .and_then(|source| self.resolve_expression(source)),
            Some(Binding::HttpResponse)
        )
    }

    fn resolve_constant_string(&self, expression: &Expression) -> Option<ConstantString> {
        constant_string(expression).or_else(|| match self.resolve_expression(expression)? {
            Binding::Constant(value) => Some(value),
            Binding::Builtin(_)
            | Binding::MaybeBuiltin(_)
            | Binding::HttpResponse
            | Binding::Environment
            | Binding::MaybeEnvironment
            | Binding::Namespace(_)
            | Binding::Shadow => None,
        })
    }

    fn resolve_constant_candidates(&self, expression: &Expression) -> Option<Vec<ConstantString>> {
        if let Some(value) = self.resolve_constant_string(expression) {
            return Some(vec![value]);
        }

        match expression {
            Expression::BinaryOperator {
                lhs,
                binop: BinOp::And(_) | BinOp::Or(_),
                rhs,
            } => merge_constant_candidates(
                self.resolve_constant_candidates(lhs),
                self.resolve_constant_candidates(rhs),
            ),
            Expression::Parentheses { expression, .. } => {
                self.resolve_constant_candidates(expression)
            }
            _ => None,
        }
    }
}

fn merge_binding_entry(bindings: &mut HashMap<String, Binding>, name: String, value: Binding) {
    if let Some(previous) = bindings.remove(&name) {
        bindings.insert(name, merge_bindings(previous, value));
    } else {
        bindings.insert(name, value);
    }
}

fn merge_optional_bindings(left: Option<Binding>, right: Option<Binding>) -> Option<Binding> {
    match (left, right) {
        (None, None) => None,
        (Some(binding), None) | (None, Some(binding)) => {
            Some(merge_bindings(binding, Binding::Shadow))
        }
        (Some(left), Some(right)) => Some(merge_bindings(left, right)),
    }
}

fn merge_constant_candidates(
    left: Option<Vec<ConstantString>>,
    right: Option<Vec<ConstantString>>,
) -> Option<Vec<ConstantString>> {
    let mut values = left.unwrap_or_default();
    values.extend(right.unwrap_or_default());
    if values.is_empty() {
        return None;
    }

    values.sort_by(|left, right| left.value.cmp(&right.value));
    values.dedup_by(|left, right| {
        if left.value == right.value {
            left.obfuscated |= right.obfuscated;
            true
        } else {
            false
        }
    });
    Some(values)
}

fn mark_indirect_binding(value: Binding) -> Binding {
    match value {
        Binding::Builtin(reference) => Binding::Builtin(BuiltinReference {
            indirect: true,
            ..reference
        }),
        Binding::MaybeBuiltin(reference) => Binding::MaybeBuiltin(BuiltinReference {
            indirect: true,
            ..reference
        }),
        other => other,
    }
}

fn merge_bindings(left: Binding, right: Binding) -> Binding {
    match (left, right) {
        (Binding::Builtin(reference), Binding::Builtin(other))
            if reference.builtin == other.builtin =>
        {
            Binding::MaybeBuiltin(BuiltinReference {
                builtin: reference.builtin,
                obfuscated: reference.obfuscated || other.obfuscated,
                possible: true,
                indirect: reference.indirect || other.indirect,
            })
        }
        (Binding::Builtin(reference), _) | (_, Binding::Builtin(reference)) => {
            Binding::MaybeBuiltin(BuiltinReference {
                possible: true,
                ..reference
            })
        }
        (Binding::MaybeBuiltin(reference), _) | (_, Binding::MaybeBuiltin(reference)) => {
            Binding::MaybeBuiltin(BuiltinReference {
                possible: true,
                ..reference
            })
        }
        (Binding::Environment, Binding::Environment) => Binding::Environment,
        (Binding::Namespace(left), Binding::Namespace(right)) if left == right => {
            Binding::Namespace(left)
        }
        (Binding::Environment, _)
        | (_, Binding::Environment)
        | (Binding::MaybeEnvironment, _)
        | (_, Binding::MaybeEnvironment) => Binding::MaybeEnvironment,
        (Binding::Constant(left), Binding::Constant(right)) if left.value == right.value => {
            Binding::Constant(ConstantString {
                value: left.value,
                obfuscated: left.obfuscated || right.obfuscated,
            })
        }
        _ => Binding::Shadow,
    }
}

fn dynamic_execution_message(
    builtin: BuiltinReference,
    risk: risk::DynamicExecutionRisk,
    indirect: bool,
) -> String {
    let invocation = if indirect {
        "The builtin was reached through an indirect reference. "
    } else {
        ""
    };
    format!(
        "Call to builtin `{}` performs {}. {invocation}{}",
        builtin.name(),
        builtin.action(),
        risk.reason()
    )
}

fn obfuscated_global_lookup_message(builtin: BuiltinReference) -> String {
    format!(
        "Obfuscated global lookup resolves builtin `{}`. This pattern conceals {}.",
        builtin.name(),
        builtin.concealment_action()
    )
}

fn possible_dynamic_execution_message(builtin: BuiltinReference) -> String {
    format!(
        "Call may resolve to builtin `{}` on one or more reachable control-flow paths. Review the supplied input and trust boundary.",
        builtin.name()
    )
}

pub(super) fn first_call_arguments(call: &FunctionCall) -> Option<&FunctionArgs> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments),
        Suffix::Call(Call::MethodCall(_)) => None,
        _ => None,
    })
}

pub(super) fn constant_string(expression: &Expression) -> Option<ConstantString> {
    constant_string_at_depth(expression, 0)
}

fn constant_string_at_depth(expression: &Expression, depth: usize) -> Option<ConstantString> {
    if depth > MAX_CONSTANT_EXPRESSION_DEPTH {
        return None;
    }

    match expression {
        Expression::String(token) => {
            let TokenType::StringLiteral { literal, .. } = token.token().token_type() else {
                return None;
            };
            decode_lua_string(&literal.to_string())
        }
        Expression::Parentheses { expression, .. } => {
            constant_string_at_depth(expression, depth + 1)
        }
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::TwoDots(_),
            rhs,
        } => join_constant_strings(
            constant_string_at_depth(lhs, depth + 1)?,
            constant_string_at_depth(rhs, depth + 1)?,
            true,
        ),
        Expression::FunctionCall(call) => constant_string_call(call, depth + 1),
        _ => None,
    }
}

fn constant_string_call(call: &FunctionCall, depth: usize) -> Option<ConstantString> {
    match static_call_target(call).as_deref() {
        Some("string.char") => constant_string_char(call),
        Some("table.concat") => constant_table_concat(call, depth),
        Some("tostring") => constant_tostring(call, depth),
        _ => constant_string_reverse(call, depth),
    }
}

fn constant_tostring(call: &FunctionCall, depth: usize) -> Option<ConstantString> {
    let FunctionArgs::Parentheses { arguments, .. } = first_call_arguments(call)? else {
        return None;
    };
    if arguments.len() != 1 {
        return None;
    }
    let argument = arguments.iter().next()?;
    match argument {
        Expression::Number(number) => bounded_constant(number.token().to_string(), true),
        Expression::String(_) => constant_string_at_depth(argument, depth + 1),
        _ => None,
    }
}

fn constant_string_char(call: &FunctionCall) -> Option<ConstantString> {
    let FunctionArgs::Parentheses { arguments, .. } = first_call_arguments(call)? else {
        return None;
    };
    let mut value = String::new();
    for argument in arguments.iter() {
        let Expression::Number(number) = argument else {
            return None;
        };
        let codepoint = parse_lua_integer(&number.token().to_string())?;
        value.push(char::from_u32(codepoint)?);
        if value.len() > MAX_CONSTANT_STRING_BYTES {
            return None;
        }
    }
    Some(ConstantString {
        value,
        obfuscated: true,
    })
}

fn constant_table_concat(call: &FunctionCall, depth: usize) -> Option<ConstantString> {
    let FunctionArgs::Parentheses { arguments, .. } = first_call_arguments(call)? else {
        return None;
    };
    let Expression::TableConstructor(table) = arguments.iter().next()? else {
        return None;
    };
    let separator = match arguments.iter().nth(1) {
        Some(expression) => constant_string_at_depth(expression, depth + 1)?.value,
        None => String::new(),
    };
    let mut parts = Vec::new();
    for field in table.fields().iter() {
        let Field::NoKey(expression) = field else {
            return None;
        };
        parts.push(constant_string_at_depth(expression, depth + 1)?.value);
    }
    bounded_constant(parts.join(&separator), true)
}

fn constant_string_reverse(call: &FunctionCall, depth: usize) -> Option<ConstantString> {
    let Prefix::Expression(expression) = call.prefix() else {
        return None;
    };
    let source = constant_string_at_depth(expression, depth + 1)?;
    let mut suffixes = call.suffixes();
    let Some(Suffix::Call(Call::MethodCall(method))) = suffixes.next() else {
        return None;
    };
    if method.name().token().to_string() != "reverse" || suffixes.next().is_some() {
        return None;
    }
    let FunctionArgs::Parentheses { arguments, .. } = method.args() else {
        return None;
    };
    if !arguments.is_empty() {
        return None;
    }
    bounded_constant(source.value.chars().rev().collect(), true)
}

fn join_constant_strings(
    left: ConstantString,
    right: ConstantString,
    obfuscated: bool,
) -> Option<ConstantString> {
    bounded_constant(
        format!("{}{}", left.value, right.value),
        obfuscated || left.obfuscated || right.obfuscated,
    )
}

fn bounded_constant(value: String, obfuscated: bool) -> Option<ConstantString> {
    (value.len() <= MAX_CONSTANT_STRING_BYTES).then_some(ConstantString { value, obfuscated })
}

pub(super) fn parse_lua_integer(text: &str) -> Option<u32> {
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .map(|hex| u32::from_str_radix(hex, 16).ok())
        .unwrap_or_else(|| text.parse::<u32>().ok())
}

fn decode_lua_string(raw: &str) -> Option<ConstantString> {
    let mut output = String::new();
    let mut characters = raw.chars().peekable();

    while let Some(character) = characters.next() {
        if character != '\\' {
            output.push(character);
        } else {
            let escaped = characters.next()?;
            match escaped {
                'a' => output.push('\u{0007}'),
                'b' => output.push('\u{0008}'),
                'f' => output.push('\u{000c}'),
                'n' => output.push('\n'),
                'r' => output.push('\r'),
                't' => output.push('\t'),
                'v' => output.push('\u{000b}'),
                '\\' | '\"' | '\'' => output.push(escaped),
                'x' => {
                    let high = characters.next()?;
                    let low = characters.next()?;
                    output.push(char::from(
                        u8::from_str_radix(&format!("{high}{low}"), 16).ok()?,
                    ));
                }
                'z' => {
                    while characters
                        .peek()
                        .is_some_and(|character| character.is_whitespace())
                    {
                        let _ = characters.next();
                    }
                }
                digit if digit.is_ascii_digit() => {
                    let mut decimal = String::from(digit);
                    for _ in 0..2 {
                        let Some(next) = characters.peek().copied() else {
                            break;
                        };
                        if !next.is_ascii_digit() {
                            break;
                        }
                        decimal.push(next);
                        let _ = characters.next();
                    }
                    output.push(char::from(decimal.parse::<u8>().ok()?));
                }
                newline @ ('\n' | '\r') => output.push(newline),
                _ => return None,
            }
        }
        if output.len() > MAX_CONSTANT_STRING_BYTES {
            return None;
        }
    }

    Some(ConstantString {
        value: output,
        obfuscated: raw.contains('\\'),
    })
}

pub(super) fn static_call_target(call: &FunctionCall) -> Option<String> {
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
            Suffix::Index(_) => return None,
            Suffix::Call(_) => return Some(target),
            #[allow(unreachable_patterns)]
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        analysis::{Resource, Rule, Severity, SourceFile},
        frontend::lua::parse_source,
    };

    use super::{DynamicCodeExecutionRule, RULE_ID};

    #[test]
    fn detects_builtin_load() {
        let findings = analyze("load(payload)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(
            findings[0].message,
            "Call to builtin `load` performs dynamic Lua code compilation. The supplied source has unknown provenance."
        );
    }

    #[test]
    fn classifies_http_callback_response_as_critical() {
        let findings =
            analyze("PerformHttpRequest(url, function(status, body)\n  load(body)()\nend)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(
            findings[0]
                .message
                .contains("HTTP response callback parameter")
        );
    }

    #[test]
    fn detects_loadstring() {
        let findings = analyze("loadstring(payload)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn detects_dofile() {
        let findings = analyze("dofile(payload)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn detects_os_execute_as_high_risk_command_execution() {
        let findings = analyze("os.execute(command)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].message.contains("`os.execute`"));
        assert!(findings[0].message.contains("operating-system command"));
    }

    #[test]
    fn detects_io_popen_through_an_alias() {
        let findings = analyze("local spawn = io.popen\nspawn(command)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].message.contains("`io.popen`"));
    }

    #[test]
    fn detects_system_command_execution_through_global_environment() {
        let findings = analyze("_G.os.execute(command)\n_ENV.io.popen(command)");

        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.severity == Severity::High)
        );
    }

    #[test]
    fn ignores_shadowed_system_command_namespace() {
        let findings = analyze("local os = {}\nos.execute(command)");

        assert!(findings.is_empty());
    }

    #[test]
    fn classifies_static_source_as_low_risk() {
        let findings = analyze("load('return 1')");

        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn classifies_obfuscated_static_source_as_high_risk() {
        let findings = analyze("load(string.char(114, 101, 116, 117, 114, 110, 32, 49))");

        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn classifies_constant_concatenation_source_as_low_risk() {
        let findings = analyze("load('return ' .. tostring(42))()");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn handles_deep_constant_candidates_without_crashing() {
        let source = format!(
            "_G[{}'load'{}](payload)",
            "(".repeat(super::MAX_CONSTANT_EXPRESSION_DEPTH + 1),
            ")".repeat(super::MAX_CONSTANT_EXPRESSION_DEPTH + 1),
        );

        let findings = analyze(&source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn classifies_local_resource_source_as_medium_risk() {
        let findings = analyze("load(LoadResourceFile('resource', 'config.lua'))");

        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn classifies_embedded_resource_payload_as_high_risk() {
        let findings = analyze(
            "load(LoadResourceFile(GetCurrentResourceName(), 'stream/Arial.ttf'):sub(87565))()",
        );

        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn ignores_load_inside_string() {
        let findings = analyze("local note = 'load(payload)'");

        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_member_load_call() {
        let findings = analyze("safe.load(payload)");

        assert!(findings.is_empty());
    }

    #[test]
    fn reports_exact_location() {
        let findings = analyze("local value = 1\n  load(value)");

        assert_eq!(findings[0].location.line, 2);
        assert_eq!(findings[0].location.column, 3);
    }

    #[test]
    fn ignores_shadowed_load() {
        let findings = analyze("local load = safe_loader\nload(payload)");

        assert!(findings.is_empty());
    }

    #[test]
    fn preserves_a_builtin_alias_after_a_conditional_reassignment() {
        let findings = analyze(
            "local loader = load\nif enabled then loader = safe_loader end\nloader(payload)",
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Medium && finding.message.contains("may resolve")
        }));
    }

    #[test]
    fn preserves_a_builtin_alias_through_boolean_fallbacks() {
        let findings = analyze("local loader = load or safe_loader\nloader(payload)");

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Medium && finding.message.contains("may resolve")
        }));
    }

    #[test]
    fn resolves_an_environment_alias_through_boolean_fallbacks() {
        let findings = analyze("local env = _ENV or _G\nenv.load(payload)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn preserves_a_possible_environment_after_a_conditional_write() {
        let findings = analyze("local env = _ENV\nif enabled then env = {} end\nenv.load(payload)");

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Medium && finding.message.contains("may resolve")
        }));
    }

    #[test]
    fn resolves_multiple_constant_environment_keys_as_possible_builtins() {
        let findings = analyze("_G[flag and 'load' or 'loadstring'](payload)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert!(findings[0].message.contains("may resolve"));
    }

    #[test]
    fn observes_deferred_writes_inside_the_current_branch() {
        let findings = analyze(
            "local loader = load\nif enabled then\n  loader = safe_loader\n  loader(payload)\nend",
        );

        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_report_builtin_compatibility_shims_as_escapes() {
        let findings =
            analyze("local loadstring = loadstring or load\nlocal loader = safe_loader or load");

        assert!(findings.is_empty());
    }

    #[test]
    fn does_not_report_builtin_presence_checks_as_escapes() {
        let findings = analyze("if load then end\nlocal available = type(load) == 'function'");

        assert!(findings.is_empty());
    }

    #[test]
    fn preserves_a_builtin_alias_after_a_while_reassignment() {
        let findings = analyze(
            "local loader = load\nwhile enabled do loader = safe_loader end\nloader(payload)",
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Medium && finding.message.contains("may resolve")
        }));
    }

    #[test]
    fn preserves_a_builtin_alias_after_a_function_body_reassignment() {
        let findings = analyze(
            "local loader = load\nlocal function reset() loader = safe_loader end\nloader(payload)",
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Medium && finding.message.contains("may resolve")
        }));
    }

    #[test]
    fn clears_a_builtin_alias_after_an_unconditional_reassignment() {
        let findings = analyze("local loader = load\nloader = safe_loader\nloader(payload)");

        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_function_parameter_named_load() {
        let findings = analyze("local callback = function(load)\n  load(payload)\nend");

        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_generic_for_variable_named_load() {
        let findings = analyze("for load in values do\n  load(payload)\nend");

        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_numeric_for_variable_named_load() {
        let findings = analyze("for load = 1, 3 do\n  load(payload)\nend");

        assert!(findings.is_empty());
    }

    #[test]
    fn ignores_global_function_declaration_named_load() {
        let findings = analyze("function load(payload)\n  load(payload)\nend");

        assert!(findings.is_empty());
    }

    #[test]
    fn resolves_chained_local_aliases() {
        let findings = analyze("local first = load\nlocal second = first\nsecond('return 1')()");

        assert!(
            findings.iter().any(|finding| {
                finding.severity == Severity::Medium && finding.location.line == 3
            })
        );
        assert_eq!(
            findings.len(),
            1,
            "tracked aliases must not emit escape findings"
        );
    }

    #[test]
    fn resolves_pcall_result_that_wraps_a_builtin() {
        let findings = analyze("local ok, chunk = pcall(load, payload)\nif ok then chunk() end");

        assert!(
            findings.iter().any(|finding| {
                finding.location.line == 1 && finding.severity == Severity::Medium
            })
        );
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.starts_with("Protected call invokes"));
    }

    #[test]
    fn reports_an_unassigned_protected_builtin_call_once() {
        let findings = analyze("pcall(load, payload)");

        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .message
                .contains("Protected call invokes builtin `load`")
        );
    }

    #[test]
    fn resolves_xpcall_result_that_wraps_an_obfuscated_builtin() {
        let findings = analyze(
            "local ok, chunk = xpcall(_G[string.char(108, 111, 97, 100)], handler, payload)\nchunk()",
        );

        assert!(findings.iter().any(|finding| {
            finding.location.line == 1 && finding.severity == Severity::Critical
        }));
    }

    #[test]
    fn ignores_shadowed_pcall() {
        let findings =
            analyze("local pcall = safe_call\nlocal ok, chunk = pcall(load, payload)\nchunk()");

        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("first-class value"));
    }

    #[test]
    fn keeps_shadowing_local_to_its_block() {
        let findings =
            analyze("do\n  local load = safe_loader\n  load(payload)\nend\nload(payload)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.line, 5);
    }

    #[test]
    fn resolves_constant_global_environment_lookups() {
        let findings = analyze(
            "_G['load']('return 1')()\n\
             _ENV['loadstring'](payload)()\n\
             rawget(_G, 'dofile')(payload)",
        );

        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[1].severity, Severity::Medium);
        assert_eq!(findings[2].severity, Severity::Medium);
    }

    #[test]
    fn resolves_constant_local_names_in_global_environment_lookups() {
        let findings = analyze("local builtin_name = 'lo' .. 'ad'\n_G[builtin_name](payload)");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn detects_an_invoked_unknown_global_environment_lookup() {
        let findings = analyze("_G[dec(name, key)](dec(payload, key))()");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].message.contains("Dynamic `_G`"));
    }

    #[test]
    fn ignores_a_non_invoked_global_environment_lookup() {
        let findings = analyze("local name = 'Config'\nlocal value = _G[name]");

        assert!(findings.is_empty());
    }

    #[test]
    fn resolves_bounded_obfuscated_constant_global_lookup() {
        let findings = analyze(
            "_G['lo' .. tostring(42):gsub('42', 'ad')](payload)\n\
             _G[table.concat({ 'l', 'o', 'a', 'd' })](payload)\n\
             _G[('daol'):reverse()](payload)",
        );

        // The first key includes an unsupported dynamic method call and remains unknown.
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.severity == Severity::Critical)
        );
    }

    #[test]
    fn matches_loader_fixture_expectations() {
        let source = include_str!("../../../fixtures/positive/test_loaders.lua");
        let findings = analyze(source);
        let cases = fixture_cases(source);

        for case in cases.iter().filter(|case| case.expects_detection()) {
            assert!(
                findings
                    .iter()
                    .any(|finding| case.contains(finding.location.line)),
                "{} should produce an FXSEC001 finding in its fixture region",
                case.id
            );
        }

        for case in cases.iter().filter(|case| case.expects_clean()) {
            assert!(
                !findings
                    .iter()
                    .any(|finding| case.contains(finding.location.line)),
                "{} should not produce an FXSEC001 finding in its fixture region",
                case.id
            );
        }

        for case in cases.iter().filter(|case| case.max_severity.is_some()) {
            let maximum = case
                .max_severity
                .expect("filtered cases have a maximum severity");
            assert!(
                findings
                    .iter()
                    .filter(|finding| case.contains(finding.location.line))
                    .all(|finding| severity_rank(finding.severity) <= severity_rank(maximum)),
                "{} should not exceed {maximum:?}",
                case.id
            );
        }
    }

    #[derive(Debug)]
    struct FixtureCase<'a> {
        id: &'a str,
        start_line: usize,
        end_line: usize,
        expects_detect: bool,
        expects_clean: bool,
        max_severity: Option<Severity>,
        known_gap: bool,
    }

    impl FixtureCase<'_> {
        fn contains(&self, line: usize) -> bool {
            (self.start_line..=self.end_line).contains(&line)
        }

        fn expects_detection(&self) -> bool {
            self.expects_detect && !self.known_gap
        }

        fn expects_clean(&self) -> bool {
            self.expects_clean || self.known_gap
        }
    }

    fn fixture_cases(source: &str) -> Vec<FixtureCase<'_>> {
        let annotations = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| {
                line.trim()
                    .strip_prefix("-- @case ")
                    .map(|case| (index, case))
            })
            .collect::<Vec<_>>();

        annotations
            .iter()
            .enumerate()
            .filter_map(|(index, (line, annotation))| {
                let id = annotation
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("id="))?;
                let end_line = annotations
                    .get(index + 1)
                    .map_or(source.lines().count(), |(next, _)| *next);
                Some(FixtureCase {
                    id,
                    start_line: line + 2,
                    end_line,
                    expects_detect: annotation.contains("expect=detect"),
                    expects_clean: annotation.contains("expect=clean"),
                    max_severity: annotation
                        .split_whitespace()
                        .find_map(|field| field.strip_prefix("max="))
                        .map(|value| {
                            fixture_severity(value).unwrap_or_else(|| {
                                panic!("{id} uses unsupported maximum severity `{value}`")
                            })
                        }),
                    known_gap: annotation.contains("status=known-gap"),
                })
            })
            .collect()
    }

    fn fixture_severity(value: &str) -> Option<Severity> {
        match value {
            "INFO" => Some(Severity::Info),
            "LOW" => Some(Severity::Low),
            "MEDIUM" => Some(Severity::Medium),
            "HIGH" => Some(Severity::High),
            "CRITICAL" => Some(Severity::Critical),
            _ => None,
        }
    }

    fn severity_rank(severity: Severity) -> u8 {
        match severity {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }

    #[test]
    fn detects_obfuscated_load_global_lookup() {
        let findings = analyze(
            "local load_fonts = _G[string.char(108, 111, 97, 100)]\n\
             load_fonts(LoadResourceFile(GetCurrentResourceName(), 'stream/Arial.ttf'):sub(87565):gsub('%.%*', ''))()",
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Critical
                && finding.location.line == 2
                && finding.message
                    == "Obfuscated global lookup resolves builtin `load`. This pattern conceals dynamic Lua code execution."
        }));
    }

    #[test]
    fn detects_obfuscated_loadstring_global_lookup() {
        let findings = analyze(
            "local compiler = _G[string.char(108, 111, 97, 100, 115, 116, 114, 105, 110, 103)]\n\
             compiler(payload)()",
        );

        assert!(findings.iter().any(|finding| {
            finding.severity == Severity::Critical
                && finding.message
                    == "Obfuscated global lookup resolves builtin `loadstring`. This pattern conceals dynamic Lua code execution."
        }));
    }

    #[test]
    fn ignores_other_obfuscated_global_lookups() {
        let findings = analyze("local print_alias = _G[string.char(112, 114, 105, 110, 116)]");

        assert!(findings.is_empty());
    }

    fn analyze(source: &str) -> Vec<crate::analysis::Finding> {
        let parsed = parse_source(source).expect("valid Lua");
        let resource = Resource::new(
            PathBuf::from("."),
            vec![SourceFile::new(PathBuf::from("test.lua"), parsed.ast)],
        );

        DynamicCodeExecutionRule.analyze(&resource)
    }
}
