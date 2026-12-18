//! Tables that hold per-player state across events, such as
//! `ActiveJobs[src] = true` in one event and `if not ActiveJobs[src] then
//! return end` in another. The flow credits such a check only when it knows
//! every place that can set an entry, so this scan lists, for each table
//! name in the server files, every assignment `Name[key] = value` that may
//! store a true value, and the names whose table may also change in ways
//! the scan does not follow.
//!
//! Tables are known by name across all server files, so two tables of the
//! same name count as one. That can only withhold the credit.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use full_moon::{
    ast::{
        Assignment, Call, Expression, FunctionArgs, FunctionCall, FunctionDeclaration, Index,
        LocalAssignment, Prefix, Suffix, UnOp, Var, punctuated::Punctuated,
    },
    node::Node,
    visitors::Visitor,
};

use crate::analysis::SourceFile;

/// Where an assignment target starts: file, line and column.
pub(crate) type Site = (PathBuf, usize, usize);

/// The assignments that may set an entry of each table, by table name.
#[derive(Debug, Default)]
pub(crate) struct StateTables {
    arms: HashMap<String, Vec<Site>>,
    escaped: HashSet<String>,
}

impl StateTables {
    pub(super) fn collect<'a>(sources: impl IntoIterator<Item = &'a SourceFile>) -> Self {
        let mut scanner = Scanner {
            tables: Self::default(),
            path: PathBuf::new(),
            allowed: HashSet::new(),
        };
        for source in sources {
            scanner.path = source.path().to_path_buf();
            scanner.visit_ast(source.ast());
        }
        scanner.tables
    }

    /// Every assignment that may store a true value in an entry of `table`,
    /// or `None` when the table may also change elsewhere: passed to a
    /// function, bound to another name, given methods, or created with
    /// entries.
    pub(crate) fn arm_sites(&self, table: &str) -> Option<&[Site]> {
        if self.escaped.contains(table) {
            return None;
        }
        self.arms.get(table).map(Vec::as_slice)
    }
}

/// The position of an assignment target, as the flow records it.
pub(crate) fn site_of(path: &Path, variable: &Var) -> Site {
    let position = variable.start_position().unwrap_or_default();
    (path.to_path_buf(), position.line(), position.character())
}

/// `Name[key]`: the table name of a single bracket index on a name.
pub(crate) fn indexed_table(variable: &Var) -> Option<(String, &Expression)> {
    let Var::Expression(variable) = variable else {
        return None;
    };
    let Prefix::Name(name) = variable.prefix() else {
        return None;
    };
    let mut suffixes = variable.suffixes();
    match (suffixes.next(), suffixes.next()) {
        (Some(Suffix::Index(Index::Brackets { expression, .. })), None) => {
            Some((name.token().to_string(), expression))
        }
        _ => None,
    }
}

/// Whether an assigned value is `nil` or `false`, which clears an entry.
pub(crate) fn clears_entry(value: Option<&Expression>) -> bool {
    value.is_none_or(|value| {
        matches!(value, Expression::Symbol(token)
            if matches!(token.token().to_string().as_str(), "nil" | "false"))
    })
}

struct Scanner {
    tables: StateTables,
    path: PathBuf,
    /// Bare names in positions that only read the table, such as
    /// `pairs(T)` or `#T`, by the address of the expression.
    allowed: HashSet<usize>,
}

/// What an assignment gives one of its targets.
#[derive(Clone, Copy)]
enum Assigned<'a> {
    Nil,
    /// One of a call's extra results, or of `...`.
    Unknown,
    Value(&'a Expression),
}

impl<'a> Assigned<'a> {
    fn of(values: &'a Punctuated<Expression>, index: usize) -> Self {
        if let Some(value) = values.iter().nth(index) {
            return Self::Value(value);
        }
        match values.iter().last() {
            Some(Expression::FunctionCall(_)) => Self::Unknown,
            Some(Expression::Symbol(token)) if token.token().to_string() == "..." => Self::Unknown,
            _ => Self::Nil,
        }
    }
}

impl Scanner {
    /// A name bound to anything but `nil` or a new empty table may hold a
    /// table that is also reached another way.
    fn bind(&mut self, name: String, value: Assigned) {
        match value {
            Assigned::Nil => {}
            Assigned::Value(Expression::TableConstructor(table)) if table.fields().is_empty() => {}
            _ => {
                self.tables.escaped.insert(name);
            }
        }
    }
}

impl Visitor for Scanner {
    fn visit_assignment(&mut self, assignment: &Assignment) {
        for (index, variable) in assignment.variables().iter().enumerate() {
            let value = Assigned::of(assignment.expressions(), index);
            if let Some((table, _)) = indexed_table(variable) {
                let stores_true = match value {
                    Assigned::Nil => false,
                    Assigned::Unknown => true,
                    Assigned::Value(value) => !clears_entry(Some(value)),
                };
                if stores_true {
                    self.tables
                        .arms
                        .entry(table)
                        .or_default()
                        .push(site_of(&self.path, variable));
                }
            } else if let Var::Name(name) = variable {
                self.bind(name.token().to_string(), value);
            }
        }
    }

    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        for (index, name) in assignment.names().iter().enumerate() {
            let value = Assigned::of(assignment.expressions(), index);
            self.bind(name.token().to_string(), value);
        }
    }

    fn visit_function_declaration(&mut self, declaration: &FunctionDeclaration) {
        // `function T:method()` binds `self` to the table.
        if declaration.name().method_name().is_some()
            && let Some(root) = declaration.name().names().iter().next()
        {
            self.tables.escaped.insert(root.token().to_string());
        }
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Prefix::Name(name) = call.prefix() else {
            return;
        };
        let name = name.token().to_string();
        match call.suffixes().next() {
            // `T:method()` passes the table as `self`.
            Some(Suffix::Call(Call::MethodCall(_))) => {
                self.tables.escaped.insert(name);
            }
            Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
                arguments,
                ..
            }))) if matches!(name.as_str(), "pairs" | "ipairs" | "next" | "type") => {
                if let Some(first) = arguments.iter().next() {
                    self.allowed.insert(std::ptr::from_ref(first) as usize);
                }
            }
            _ => {}
        }
    }

    fn visit_expression(&mut self, expression: &Expression) {
        match expression {
            Expression::UnaryOperator {
                unop: UnOp::Hash(_),
                expression,
            } => {
                self.allowed
                    .insert(std::ptr::from_ref(expression.as_ref()) as usize);
            }
            Expression::Var(Var::Name(name))
                if !self
                    .allowed
                    .contains(&(std::ptr::from_ref(expression) as usize)) =>
            {
                self.tables.escaped.insert(name.token().to_string());
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(code: &str) -> StateTables {
        let ast = full_moon::parse(code).expect("test code parses");
        let mut scanner = Scanner {
            tables: StateTables::default(),
            path: PathBuf::from("server.lua"),
            allowed: HashSet::new(),
        };
        scanner.visit_ast(&ast);
        scanner.tables
    }

    #[test]
    fn lists_every_assignment_that_may_set_an_entry() {
        let tables = scan(
            "local Jobs = {}\nJobs[source] = true\nJobs[source] = nil\nJobs[1], Jobs[2] = f()\nJobs[3] = false\n",
        );
        let lines = tables
            .arm_sites("Jobs")
            .unwrap()
            .iter()
            .map(|(_, line, _)| *line)
            .collect::<Vec<_>>();
        assert_eq!(lines, [2, 4, 4]);
        assert_eq!(tables.arm_sites("Other"), None);
    }

    #[test]
    fn reads_that_cannot_change_the_table_are_not_escapes() {
        let tables = scan(
            "local Jobs = {}\nJobs[source] = true\nfor id in pairs(Jobs) do Jobs[id] = nil end\nprint(#Jobs, type(Jobs))\nJobs = {}\n",
        );
        assert!(tables.arm_sites("Jobs").is_some());
    }

    #[test]
    fn a_table_reached_another_way_is_escaped() {
        for code in [
            "local Jobs = {}\nJobs[source] = true\nexports('jobs', function() return Jobs end)\n",
            "local Jobs = {}\nJobs[source] = true\nlocal alias = Jobs\n",
            "local Jobs = {}\nJobs[source] = true\ntable.insert(Jobs, 1)\n",
            "local Jobs = { [1] = true }\nJobs[source] = true\n",
            "local Jobs = GetJobs()\nJobs[source] = true\n",
            "local Jobs = {}\nfunction Jobs:start(id) self[id] = true end\nJobs[source] = true\n",
            "local Jobs = {}\nJobs:start(source)\nJobs[source] = true\n",
        ] {
            assert_eq!(scan(code).arm_sites("Jobs"), None, "{code}");
        }
    }
}
