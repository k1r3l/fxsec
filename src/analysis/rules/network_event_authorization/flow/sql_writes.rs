//! Values a parameterized SQL statement writes to columns that policies
//! declare sensitive, such as a player's money or job. Only plain
//! `UPDATE table SET column = ?, ...` and `INSERT INTO table (columns)
//! VALUES (?, ...)` statements with static text are read; anything else is
//! left alone.

use full_moon::ast::{Expression, Field, FunctionCall};

use crate::analysis::{Severity, lua::constant_string};
use crate::policy::{SqlQuerySpec, SqlTransactionSpec};

use super::{FlowVisitor, ValueFact, syntax::without_parentheses};

/// Where a column's value comes from in the bound parameters.
#[derive(Clone, Debug, PartialEq)]
enum Placeholder {
    /// The zero-based `?` among all positional placeholders.
    Positional(usize),
    /// `@name` or `:name`.
    Named(String),
}

/// The table a statement writes; for each column, the placeholders its new
/// value is built from; every column it assigns; and the `column = ?`
/// filters of its `WHERE` clause, with whether they are joined by `OR`.
#[derive(Debug, Default, PartialEq)]
struct SqlWrite {
    table: String,
    columns: Vec<(String, Vec<Placeholder>)>,
    assigned: Vec<String>,
    filters: Vec<(String, Placeholder)>,
    any_filter: bool,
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
        let value_of = |placeholder: &Placeholder| match placeholder {
            Placeholder::Positional(index) => positional.get(*index).copied(),
            Placeholder::Named(name) => named
                .iter()
                .find(|(key, _)| key.trim_start_matches(['@', ':']) == name)
                .map(|(_, value)| *value),
        };
        for (column, placeholders) in &write.columns {
            if !self.policy.is_sensitive_column(&write.table, column) {
                continue;
            }
            if placeholders
                .iter()
                .filter_map(value_of)
                .any(|value| self.fact(value).is_client_controlled())
            {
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
        // The row: a statement that changes a sensitive column of the row a
        // client names, by a column a policy declares names its owner, may
        // change another player's state. A filter that also matches the
        // triggering player's own identity keeps the row theirs.
        if !write
            .assigned
            .iter()
            .any(|column| self.policy.is_sensitive_column(&write.table, column))
        {
            return;
        }
        let owner_values = write
            .filters
            .iter()
            .filter(|(column, _)| self.policy.is_owner_column(&write.table, column))
            .filter_map(|(_, placeholder)| value_of(placeholder))
            .map(|value| self.fact(value))
            .collect::<Vec<_>>();
        let scoped = !write.any_filter
            && owner_values
                .iter()
                .any(|fact| matches!(fact, ValueFact::TrustedSource | ValueFact::ServerPlayer));
        if !scoped && owner_values.iter().any(|fact| fact.is_client_controlled()) {
            self.report_asset(
                call,
                Severity::High,
                "client-identity",
                &format!(
                    "The client chooses which player's row of `{}` the statement changes, through a column that names the row's owner.",
                    write.table
                ),
            );
        }
    }
}

/// Reads `UPDATE table SET column = ?, ... [WHERE ...]` or `INSERT INTO
/// table (columns) VALUES (...)`. A column takes every placeholder of its
/// value, as in `money = money + ?` or `money = JSON_SET(money, '$.cash',
/// ?, '$.bank', ?)`.
fn parse_sql_write(text: &str) -> Option<SqlWrite> {
    let text = text.replace('`', "");
    let lower = text.to_ascii_lowercase();
    let words = lower.split_whitespace().collect::<Vec<_>>();
    match words.as_slice() {
        ["update", table, "set", ..] => {
            let set_start = lower.find(" set ")? + " set ".len();
            let where_at = find_keyword(&lower, set_start, " where ");
            let set_end = where_at.unwrap_or(lower.len());
            let mut write = SqlWrite {
                table: table.trim_end_matches(',').to_owned(),
                ..SqlWrite::default()
            };
            let mut offset = set_start;
            for assignment in split_top_level(&text[set_start..set_end]) {
                let before = count_positional(&text[..offset]);
                offset += assignment.len() + 1;
                let Some((column, value)) = assignment.split_once('=') else {
                    continue;
                };
                let column = unqualified(column);
                write.assigned.push(column.clone());
                let placeholders = placeholders(value, before);
                if !placeholders.is_empty() {
                    write.columns.push((column, placeholders));
                }
            }
            if let Some(where_at) = where_at {
                let start = where_at + " where ".len();
                let end = [" order by ", " limit "]
                    .iter()
                    .filter_map(|keyword| find_keyword(&lower, start, keyword))
                    .min()
                    .unwrap_or(lower.len());
                let (conditions, any) = split_conditions(&text[start..end]);
                write.any_filter = any;
                let mut offset = start;
                for condition in conditions {
                    let before = count_positional(&text[..offset]);
                    offset += condition.len();
                    let Some((column, value)) = condition.split_once('=') else {
                        continue;
                    };
                    if column.ends_with(['<', '>', '!']) {
                        continue;
                    }
                    if let [placeholder] = placeholders(value, before).as_slice() {
                        write
                            .filters
                            .push((unqualified(column), placeholder.clone()));
                    }
                }
            }
            Some(write)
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
            let mut write = SqlWrite {
                table: table.to_owned(),
                ..SqlWrite::default()
            };
            let mut before = count_positional(&text[..values_open]);
            for (name, value) in names.iter().zip(values.iter()) {
                let placeholders = placeholders(value, before);
                if !placeholders.is_empty() {
                    write.columns.push((name.trim().to_owned(), placeholders));
                }
                write.assigned.push(name.trim().to_owned());
                before += count_positional(value);
            }
            Some(write)
        }
        _ => None,
    }
}

/// A column name without its table, as `citizenid` for `p.citizenid`.
fn unqualified(column: &str) -> String {
    let column = column.trim();
    column
        .rsplit_once('.')
        .map_or(column, |(_, name)| name)
        .to_owned()
}

/// Splits a `WHERE` clause on `AND` and `OR` outside parentheses and
/// quotes, keeping the separators with the part before them so the parts
/// add up to the clause, and tells whether any `OR` or parenthesis makes a
/// filter optional.
fn split_conditions(text: &str) -> (Vec<&str>, bool) {
    let lower = text.to_ascii_lowercase();
    let mut parts = Vec::new();
    let (mut depth, mut quote, mut start) = (0usize, None, 0);
    let mut optional = false;
    let bytes = lower.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let character = bytes[index] as char;
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '(') => {
                depth += 1;
                optional = true;
            }
            (None, ')') => depth = depth.saturating_sub(1),
            (None, ' ') if depth == 0 => {
                for (keyword, is_or) in [(" and ", false), (" or ", true)] {
                    if lower[index..].starts_with(keyword) {
                        optional |= is_or;
                        parts.push(&text[start..index + keyword.len()]);
                        start = index + keyword.len();
                        index += keyword.len() - 1;
                        break;
                    }
                }
            }
            _ => {}
        }
        index += 1;
    }
    parts.push(&text[start..]);
    (parts, optional)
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

/// The placeholders of a value expression, numbering `?` from `before`.
fn placeholders(value: &str, before: usize) -> Vec<Placeholder> {
    let named = value
        .split(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '_' | '@' | ':'))
        })
        .filter(|token| token.len() > 1 && (token.starts_with('@') || token.starts_with(':')))
        .map(|token| Placeholder::Named(token[1..].to_owned()));
    (before..before + count_positional(value))
        .map(Placeholder::Positional)
        .chain(named)
        .collect()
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
                ("money".to_owned(), vec![Placeholder::Positional(0)]),
                ("charinfo".to_owned(), vec![Placeholder::Positional(1)]),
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
                vec![Placeholder::Named("amount".to_owned())]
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
                ("citizenid".to_owned(), vec![Placeholder::Positional(0)]),
                ("group".to_owned(), vec![Placeholder::Positional(1)]),
                ("grade".to_owned(), vec![Placeholder::Positional(2)]),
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

    #[test]
    fn a_column_takes_every_placeholder_of_its_value() {
        let write = parse_sql_write(
            "UPDATE players SET money = JSON_SET(money, '$.cash', ?, '$.bank', ?) WHERE citizenid = ?",
        )
        .unwrap();
        assert_eq!(
            write.columns,
            [(
                "money".to_owned(),
                vec![Placeholder::Positional(0), Placeholder::Positional(1)]
            )]
        );
        assert_eq!(
            write.filters,
            [("citizenid".to_owned(), Placeholder::Positional(2))]
        );
        assert!(!write.any_filter);
    }

    #[test]
    fn reads_where_filters_and_literal_assignments() {
        let write = parse_sql_write(
            "UPDATE players p SET money = '{}' WHERE p.citizenid = @cid AND grade >= ? OR license = ? LIMIT 1",
        );
        // `players p` is not `UPDATE table SET`; a statement FXSEC cannot
        // read is left alone.
        assert!(write.is_none());
        let write = parse_sql_write(
            "update players set money = '{}', job = ? where license = ? and citizenid = @cid or id = 1 limit 1",
        )
        .unwrap();
        assert_eq!(write.assigned, ["money", "job"]);
        assert_eq!(
            write.filters,
            [
                ("license".to_owned(), Placeholder::Positional(1)),
                ("citizenid".to_owned(), Placeholder::Named("cid".to_owned())),
            ]
        );
        assert!(write.any_filter);
    }
}
