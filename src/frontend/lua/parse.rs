use std::thread;

use full_moon::{LuaVersion, ast::Ast, parse_fallible};

use crate::scan_limits::ScanLimits;

const PARSER_STACK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct ParsedFile {
    pub ast: Ast,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub line: usize,
    pub column: usize,
}

pub fn parse_source(source: &str) -> Result<ParsedFile, Vec<ParseError>> {
    parse_source_with_limits(source, ScanLimits::default())
}

pub fn parse_source_with_limits(
    source: &str,
    limits: ScanLimits,
) -> Result<ParsedFile, Vec<ParseError>> {
    enforce_source_limits(source, limits)?;

    let source = normalize_cfx_optional_indexes(source);
    let parser = thread::Builder::new()
        .name("fxsec-lua-parser".to_owned())
        .stack_size(PARSER_STACK_BYTES)
        .spawn(move || parse_source_inner(&source))
        .map_err(|error| {
            vec![ParseError {
                message: format!("could not start Lua parser: {error}"),
                line: 1,
                column: 1,
            }]
        })?;

    parser.join().map_err(|_| {
        vec![ParseError {
            message: "Lua parser terminated unexpectedly".to_owned(),
            line: 1,
            column: 1,
        }]
    })?
}

/// Full Moon currently accepts CfxLua's `?.` safe navigation but not `?[index]`.
/// For AST-only analysis, ordinary indexing preserves the relevant expression shape;
/// replacing `?` with a space keeps every subsequent source position unchanged.
fn normalize_cfx_optional_indexes(source: &str) -> String {
    let mut normalized = source.as_bytes().to_vec();
    let mut changed = false;
    let mut index = 0usize;

    while index < normalized.len() {
        match normalized[index] {
            b'\'' | b'\"' | b'`' => index = skip_quoted(&normalized, index),
            b'-' if normalized.get(index + 1) == Some(&b'-') => {
                index = skip_comment(&normalized, index + 2);
            }
            b'[' => {
                index = long_bracket_start(&normalized, index)
                    .map_or(index + 1, |(equals, content_start)| {
                        skip_long_bracket(&normalized, content_start, equals)
                    });
            }
            b'?' if normalized.get(index + 1) == Some(&b'[') => {
                normalized[index] = b' ';
                changed = true;
                index += 1;
            }
            _ => index += 1,
        }
    }

    if changed {
        String::from_utf8(normalized).unwrap_or_else(|_| source.to_owned())
    } else {
        source.to_owned()
    }
}

fn parse_source_inner(source: &str) -> Result<ParsedFile, Vec<ParseError>> {
    let result = parse_fallible(source, LuaVersion::cfxlua());
    let errors = result
        .errors()
        .iter()
        .map(|error| {
            let (start, _) = error.range();
            ParseError {
                message: error.to_string(),
                line: start.line(),
                column: start.character(),
            }
        })
        .collect::<Vec<_>>();

    if errors.is_empty() {
        Ok(ParsedFile {
            ast: result.into_ast(),
        })
    } else {
        Err(errors)
    }
}

fn enforce_source_limits(source: &str, limits: ScanLimits) -> Result<(), Vec<ParseError>> {
    if source.len() > limits.max_file_bytes {
        return Err(limit_error(format!(
            "not analyzed (limit): source exceeds the {}-byte file-size limit",
            limits.max_file_bytes
        )));
    }

    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut concat_operators = 0usize;
    let mut index = 0usize;

    while index < bytes.len() {
        match bytes[index] {
            b'\'' | b'\"' | b'`' => index = skip_quoted(bytes, index),
            b'-' if bytes.get(index + 1) == Some(&b'-') => {
                index = skip_comment(bytes, index + 2);
            }
            b'[' => {
                if let Some((equals, content_start)) = long_bracket_start(bytes, index) {
                    index = skip_long_bracket(bytes, content_start, equals);
                } else {
                    depth += 1;
                    index += 1;
                }
            }
            b'(' | b'{' => {
                depth += 1;
                index += 1;
            }
            b'.' if bytes.get(index + 1) == Some(&b'.') => {
                concat_operators += 1;
                index += 2;
            }
            b']' | b')' | b'}' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            _ => index += 1,
        }

        if depth > limits.max_delimiter_nesting {
            return Err(limit_error(format!(
                "not analyzed (limit): source exceeds the {}-level delimiter nesting limit",
                limits.max_delimiter_nesting
            )));
        }
        if concat_operators > limits.max_concat_operators {
            return Err(limit_error(format!(
                "not analyzed (limit): source exceeds the {}-operator concatenation limit",
                limits.max_concat_operators
            )));
        }
    }

    Ok(())
}

fn limit_error(message: String) -> Vec<ParseError> {
    vec![ParseError {
        message,
        line: 1,
        column: 1,
    }]
}

fn skip_quoted(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
        } else if bytes[index] == quote {
            return index + 1;
        } else {
            index += 1;
        }
    }
    bytes.len()
}

fn skip_comment(bytes: &[u8], start: usize) -> usize {
    if let Some((equals, content_start)) = long_bracket_start(bytes, start) {
        skip_long_bracket(bytes, content_start, equals)
    } else {
        bytes[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(bytes.len(), |offset| start + offset + 1)
    }
}

fn long_bracket_start(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    if bytes.get(start) != Some(&b'[') {
        return None;
    }

    let mut index = start + 1;
    while bytes.get(index) == Some(&b'=') {
        index += 1;
    }
    (bytes.get(index) == Some(&b'[')).then_some((index - start - 1, index + 1))
}

fn skip_long_bracket(bytes: &[u8], mut index: usize, equals: usize) -> usize {
    while index < bytes.len() {
        if bytes[index] == b']'
            && bytes
                .get(index + 1..index + 1 + equals)
                .is_some_and(|markers| markers.iter().all(|marker| *marker == b'='))
            && bytes.get(index + 1 + equals) == Some(&b']')
        {
            return index + equals + 2;
        }
        index += 1;
    }
    bytes.len()
}

#[cfg(test)]
mod tests {
    use crate::scan_limits::ScanLimits;

    use super::{parse_source, parse_source_with_limits};

    #[test]
    fn accepts_cfxlua_syntax() {
        assert!(parse_source("local message = `hello ${name}`").is_ok());
    }

    #[test]
    fn accepts_cfxlua_optional_bracket_navigation() {
        assert!(parse_source("local item = data?.vehicles?[class]?.pickItem?[name]").is_ok());
    }

    #[test]
    fn reports_invalid_programs() {
        assert!(parse_source("local =").is_err());
    }

    #[test]
    fn rejects_excessive_delimiter_nesting_before_parsing() {
        let source = format!(
            "local value = {}true{}",
            "(".repeat(ScanLimits::DEFAULT_MAX_DELIMITER_NESTING + 1),
            ")".repeat(ScanLimits::DEFAULT_MAX_DELIMITER_NESTING + 1),
        );

        let errors = parse_source(&source).expect_err("input exceeds the nesting limit");
        assert!(errors[0].message.contains("delimiter nesting limit"));
    }

    #[test]
    fn rejects_sources_larger_than_the_parser_budget() {
        let source = "-".repeat(ScanLimits::DEFAULT_MAX_FILE_BYTES + 1);

        let errors = parse_source(&source).expect_err("input exceeds the source-size limit");
        assert!(errors[0].message.contains("file-size limit"));
    }

    #[test]
    fn rejects_excessive_concatenation_before_parsing() {
        let source = format!(
            "local value = {}",
            std::iter::repeat_n("'x'", ScanLimits::DEFAULT_MAX_CONCAT_OPERATORS + 2)
                .collect::<Vec<_>>()
                .join(" .. "),
        );

        let errors = parse_source(&source).expect_err("input exceeds the concatenation limit");
        assert!(errors[0].message.contains("concatenation limit"));
    }

    #[test]
    fn accepts_a_larger_file_when_the_scan_budget_is_raised() {
        let source = "-".repeat(128);
        let limits = ScanLimits {
            max_file_bytes: 128,
            ..ScanLimits::default()
        };

        assert!(parse_source_with_limits(&source, limits).is_ok());
    }
}
