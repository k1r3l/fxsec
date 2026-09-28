use full_moon::{LuaVersion, parse_fallible};

pub enum ParseOutcome {
    Ok,
    WithErrors(Vec<String>),
}

pub fn parse_source(code: &str) -> ParseOutcome {
    let result = parse_fallible(code, LuaVersion::cfxlua());
    let errors: Vec<String> = result.errors().iter().map(|e| e.to_string()).collect();
    if errors.is_empty() {
        ParseOutcome::Ok
    } else {
        ParseOutcome::WithErrors(errors)
    }
}
