//! Syntax checks for the names and call targets that policies declare.

use std::path::{Component, PathBuf};

use anyhow::{Result, bail};

/// A dotted call target whose segments after the first may contain `-`,
/// as resource names in `exports['qb-core']` do.
/// A local event name such as `esx:getSharedObject`: printable ASCII
/// without spaces or quotes.
pub(super) fn valid_event_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'\''))
}

pub(super) fn valid_factory(value: &str) -> bool {
    let mut parts = value.split('.');
    parts
        .next()
        .is_some_and(|first| valid_method(first) && !first.is_empty())
        && value.contains('.')
        && parts.all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
}

pub(super) fn valid_method(value: &str) -> bool {
    value.split('.').all(|part| {
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// A dotted path below a player object whose segments are names, each
/// optionally followed by `()` for a getter called without arguments, as in
/// `getJob().name`.
pub(super) fn valid_player_field(value: &str) -> bool {
    value
        .split('.')
        .all(|part| valid_method(part.strip_suffix("()").unwrap_or(part)))
}

/// A state bag key: 1 to 64 visible ASCII characters.
pub(super) fn valid_state_key(value: &str) -> bool {
    (1..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(super) fn valid_exclusion(value: &str) -> Result<PathBuf> {
    if value.is_empty()
        || value
            .chars()
            .any(|character| matches!(character, '\\' | ':' | '*' | '?'))
    {
        bail!("invalid excluded directory `{value}`; use a relative path with forward slashes");
    }
    let path = PathBuf::from(value);
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
        || value.split('/').any(str::is_empty)
    {
        bail!("invalid excluded directory `{value}`; use a relative path without `.` or `..`");
    }
    Ok(path)
}

pub(super) fn valid_resource(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// A dotted call target. The resource segment of an export target may
/// contain `-`, as in `exports.qb-inventory.RemoveItem`.
pub(super) fn valid_target(value: &str) -> bool {
    let resource = value
        .strip_prefix("exports.")
        .and_then(|rest| rest.split('.').next());
    value.split('.').enumerate().all(|(index, part)| {
        if index == 1 && resource.is_some() {
            return !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
        }
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }) && value.contains('.')
}
