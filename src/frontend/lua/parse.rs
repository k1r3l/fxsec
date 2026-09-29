use full_moon::{LuaVersion, ast::Ast, parse_fallible};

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

#[cfg(test)]
mod tests {
    use super::parse_source;

    #[test]
    fn accepts_cfxlua_syntax() {
        assert!(parse_source("local message = `hello ${name}`").is_ok());
    }

    #[test]
    fn reports_invalid_programs() {
        assert!(parse_source("local =").is_err());
    }
}
