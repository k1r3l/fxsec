//! Values a parameterized SQL statement writes to columns that policies
//! declare sensitive, such as a player's money or job. Only plain
//! `UPDATE table SET column = ?, ...` and `INSERT INTO table (columns)
//! VALUES (?, ...)` statements with static text are read; anything else is
//! left alone.

use full_moon::ast::{Expression, Field, FunctionCall};

use crate::analysis::{Severity, lua::constant_string};
use crate::policy::{SqlQuerySpec, SqlTransactionSpec};

use super::{FlowVisitor, syntax::without_parentheses};

/// Where a column's value comes from in the bound parameters.
#[derive(Debug, PartialEq)]
enum Placeholder {
    /// The zero-based `?` among all positional placeholders.
    Positional(usize),
    /// `@name` or `:name`.
    Named(String),
}

/// The table a statement writes and, for each column, the placeholder that
/// supplies its value.
#[derive(Debug, PartialEq)]
struct SqlWrite {
    table: String,
    columns: Vec<(String, Placeholder)>,
}

impl FlowVisitor<'_> {
    /// Reports client values a parameterized statement writes to sensitive
    /// columns.
    pub(super) fn inspect_sql_write(
        &mut self,
        call: &FunctionCall,
        query: &SqlQuerySpec,
        arguments: &[&Expression],
    ) {
        if let Some(text) = arguments.get(query.arguments.query()) {
            let parameters = query
                .arguments
                .parameters()
                .and_then(|index| arguments.get(index).copied());
            self.inspect_sql_statement_write(call, text, parameters);
        }
    }

    /// Checks each statement of a transaction: client data in its SQL text,
    /// and client values it writes to sensitive columns.
    pub(super) fn inspect_sql_transaction(
        &mut self,
        call: &FunctionCall,
        transaction: &SqlTransactionSpec,
        arguments: &[&Expression],
    ) {
        let Some(queries) = arguments.get(transaction.arguments.queries()).copied() else {
            return;
        };
        let shared = transaction
            .arguments
            .parameters()
            .and_then(|index| arguments.get(index).copied());
        let Expression::TableConstructor(statements) = without_parentheses(queries) else {
            // Statements built elsewhere: only a table the client supplies
            // is known to be unsafe.
            if self.fact(queries).is_client_influenced() {
                self.report(
                    call,
                    Severity::Critical,
                    "sqli",
                    "Client-controlled statements run in an SQL transaction.",
                );
            }
            return;
        };
        for field in statements.fields() {
            let entry = match field {
                Field::NoKey(value)
                | Field::NameKey { value, .. }
                | Field::ExpressionKey { value, .. } => value,
                _ => continue,
            };
            let (text, parameters) = match without_parentheses(entry) {
                // `{ query = sql, parameters = params }`, or `values`, or the
                // pair `{ sql, params }`.
                Expression::TableConstructor(statement) => {
                    let mut keyed = std::collections::HashMap::new();
                    let mut positional = Vec::new();
                    for field in statement.fields() {
                        match field {
                            Field::NoKey(value) => positional.push(value),
                            Field::NameKey { key, value, .. } => {
                                keyed.insert(key.token().to_string(), value);
                            }
                            Field::ExpressionKey { key, value, .. } => {
                                if let Some(key) = constant_string(key) {
                                    keyed.insert(key, value);
                                }
                            }
                            _ => {}
                        }
                    }
                    match keyed.get("query") {
                        Some(text) => (
                            Some(*text),
                            keyed
                                .get("parameters")
                                .or_else(|| keyed.get("values"))
                                .copied(),
                        ),
                        None => (positional.first().copied(), positional.get(1).copied()),
                    }
                }
                // Plain SQL text uses the shared parameters.
                text => (Some(text), shared),
            };
            let Some(text) = text else {
                continue;
            };
            if self.fact(text).is_client_influenced() {
                self.report(
                    call,
                    Severity::Critical,
                    "sqli",
                    "Client-controlled value is interpolated into an SQL query.",
                );
            }
            self.inspect_sql_statement_write(call, text, parameters);
        }
    }

    /// Reports client values that one parameterized statement, with static
    /// SQL text `text` and the values `parameters`, writes to sensitive
    /// columns.
    fn inspect_sql_statement_write(
        &mut self,
        call: &FunctionCall,
        text: &Expression,
        parameters: Option<&Expression>,
    ) {
        let (Some(text), Some(Expression::TableConstructor(parameters))) =
            (constant_string(text), parameters.map(without_parentheses))
        else {
            return;
        };
        let Some(write) = parse_sql_write(&text) else {
            return;
        };
        let mut positional = Vec::new();
        let mut named = Vec::new();
        for field in parameters.fields() {
            match field {
                Field::NoKey(value) => positional.push(value),
                Field::NameKey { key, value, .. } => named.push((key.token().to_string(), value)),
                Field::ExpressionKey { key, value, .. } => {
                    if let Some(key) = constant_string(key) {
                        named.push((key, value));
                    }
                }
                _ => {}
            }
        }
        for (column, placeholder) in &write.columns {
            if !self.policy.is_sensitive_column(&write.table, column) {
                continue;
            }
            let value = match placeholder {
                Placeholder::Positional(index) => positional.get(*index).copied(),
                Placeholder::Named(name) => named
                    .iter()
                    .find(|(key, _)| key.trim_start_matches(['@', ':']) == name)
                    .map(|(_, value)| *value),
            };
            if value.is_some_and(|value| self.fact(value).is_client_controlled()) {
                self.report_asset(
                    call,
                    Severity::High,
                    "client-value-to-sink",
                    &format!(
                        "Client-controlled value is written to the sensitive column `{}.{column}`.",
                        write.table
                    ),
                );
            }
        }
    }
}

/// Reads `UPDATE table SET column = ?, ...` or `INSERT INTO table (columns)
/// VALUES (...)`. A column whose value holds one placeholder, as in
/// `money = money + ?`, takes that placeholder; other columns are skipped.
fn parse_sql_write(text: &str) -> Option<SqlWrite> {
    let text = text.replace('`', "");
    let lower = text.to_ascii_lowercase();
    let words = lower.split_whitespace().collect::<Vec<_>>();
    match words.as_slice() {
        ["update", table, "set", ..] => {
            let set_start = lower.find(" set ")? + " set ".len();
            let set_end = find_keyword(&lower, set_start, " where ").unwrap_or(lower.len());
            let positional_before = count_positional(&text[..set_start]);
            let mut columns = Vec::new();
            let mut offset = set_start;
            for assignment in split_top_level(&text[set_start..set_end]) {
                let placeholders_before =
                    positional_before + count_positional(&text[set_start..offset]);
                offset += assignment.len() + 1;
                let Some((column, value)) = assignment.split_once('=') else {
                    continue;
                };
                if let Some(placeholder) = single_placeholder(value, placeholders_before) {
                    columns.push((column.trim().to_owned(), placeholder));
                }
            }
            Some(SqlWrite {
                table: table.trim_end_matches(',').to_owned(),
                columns,
            })
        }
        ["insert" | "replace", "into", table, ..] => {
            let table = table.split('(').next().filter(|table| !table.is_empty())?;
            let open = text.find('(')?;
            let close = open + text[open..].find(')')?;
            let values_at = find_keyword(&lower, close, "values")?;
            let values_open = values_at + text[values_at..].find('(')?;
            let values_close = values_open + text[values_open..].rfind(')')?;
            let names = split_top_level(&text[open + 1..close]);
            let values = split_top_level(&text[values_open + 1..values_close]);
            if names.len() != values.len() {
                return None;
            }
            let mut columns = Vec::new();
            let mut placeholders = count_positional(&text[..values_open]);
            for (name, value) in names.iter().zip(values.iter()) {
                if let Some(placeholder) = single_placeholder(value, placeholders) {
                    columns.push((name.trim().to_owned(), placeholder));
                }
                placeholders += count_positional(value);
            }
            Some(SqlWrite {
                table: table.to_owned(),
                columns,
            })
        }
        _ => None,
    }
}

fn find_keyword(lower: &str, from: usize, keyword: &str) -> Option<usize> {
    lower.get(from..)?.find(keyword).map(|index| index + from)
}

/// Splits on commas outside parentheses and quotes.
fn split_top_level(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut quote, mut start) = (0usize, None, 0);
    for (index, character) in text.char_indices() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, ',') if depth == 0 => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// Counts `?` placeholders outside quotes.
fn count_positional(text: &str) -> usize {
    let mut quote = None;
    let mut count = 0;
    for character in text.chars() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '?') => count += 1,
            _ => {}
        }
    }
    count
}

/// The one placeholder in a value expression, numbering `?` from `before`.
fn single_placeholder(value: &str, before: usize) -> Option<Placeholder> {
    let positional = count_positional(value);
    let named = value
        .split(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '_' | '@' | ':'))
        })
        .filter(|token| token.len() > 1 && (token.starts_with('@') || token.starts_with(':')))
        .map(|token| token[1..].to_owned())
        .collect::<Vec<_>>();
    match (positional, named.as_slice()) {
        (1, []) => Some(Placeholder::Positional(before)),
        (0, [name]) => Some(Placeholder::Named(name.clone())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_update_columns_and_their_positional_placeholders() {
        let write = parse_sql_write(
            "UPDATE `players` SET money = ?, charinfo = JSON_SET(charinfo, '$.x', ?) WHERE citizenid = ?",
        )
        .unwrap();
        assert_eq!(write.table, "players");
        assert_eq!(
            write.columns,
            [
                ("money".to_owned(), Placeholder::Positional(0)),
                ("charinfo".to_owned(), Placeholder::Positional(1)),
            ]
        );
    }

    #[test]
    fn reads_named_placeholders_and_arithmetic() {
        let write = parse_sql_write(
            "update users set accounts = accounts + @amount where identifier = @id",
        )
        .unwrap();
        assert_eq!(
            write.columns,
            [(
                "accounts".to_owned(),
                Placeholder::Named("amount".to_owned())
            )]
        );
    }

    #[test]
    fn reads_insert_columns() {
        let write = parse_sql_write(
            "INSERT INTO player_groups (citizenid, `group`, type, grade) VALUES (?, ?, 'job', ?)",
        )
        .unwrap();
        assert_eq!(write.table, "player_groups");
        assert_eq!(
            write.columns,
            [
                ("citizenid".to_owned(), Placeholder::Positional(0)),
                ("group".to_owned(), Placeholder::Positional(1)),
                ("grade".to_owned(), Placeholder::Positional(2)),
            ]
        );
    }

    #[test]
    fn leaves_other_statements_alone() {
        assert!(parse_sql_write("SELECT money FROM players WHERE citizenid = ?").is_none());
        assert!(parse_sql_write("DELETE FROM players WHERE citizenid = ?").is_none());
        let mismatched = parse_sql_write("INSERT INTO players (money, job) VALUES (?)");
        assert!(mismatched.is_none());
    }
}
