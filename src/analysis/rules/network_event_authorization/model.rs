use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    rc::Rc,
};

use full_moon::ast::{FunctionBody, Parameter};

mod collector;
mod link;
mod registration;
mod sources;
mod state_tables;
pub(crate) use collector::{module_local_prefix, own_export_key};
use registration::HandlerSignature;
pub(crate) use state_tables::{Site, StateTables, clears_entry, indexed_table, site_of};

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
pub(crate) struct HandlerParameter {
    pub name: String,
    pub trust: ParameterTrust,
}

#[derive(Clone, Debug)]
pub(crate) struct Handler {
    pub event_name: String,
    /// Whether the handler serves a network event or a callback. The flow
    /// does not depend on it; the model tests check it.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the model tests read it"))]
    pub kind: HandlerKind,
    pub parameters: Vec<HandlerParameter>,
    pub body: FunctionBody,
    pub helpers: HashMap<String, FunctionBody>,
    /// File-level names bound to a framework table under another name when
    /// the handler was registered, mapped to the table's canonical path.
    pub core_aliases: HashMap<String, String>,
    /// Names bound to file locals where the handler was registered. Such a
    /// name hides a global function of the same name.
    pub local_names: HashSet<String>,
    /// Global functions of the resource's server files, by name.
    pub globals: Rc<GlobalFunctions>,
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
    /// A server command registered as restricted, which only players
    /// allowed its ACE may run.
    pub restricted_command: bool,
}

/// The global functions the server files of a resource declare with
/// `function Name(...) ... end` at file level, by name. A name assigned
/// anything else, or declared in a branch, loop or function, is left out.
pub(crate) type GlobalFunctions = HashMap<String, GlobalFunction>;

/// A global function and what its body sees where it is declared.
#[derive(Clone, Debug)]
pub(crate) struct GlobalFunction {
    pub body: FunctionBody,
    pub helpers: HashMap<String, FunctionBody>,
    pub core_aliases: HashMap<String, String>,
    pub local_names: HashSet<String>,
    pub path: PathBuf,
    /// Declared in a branch at file level, so the name may instead hold
    /// whatever it held before, such as a native, if the branch did not
    /// run.
    pub conditional: bool,
    /// Other definitions the name may hold instead, declared in other
    /// branches at file level, as in each arm of an `if`/`else`.
    pub alternatives: Vec<GlobalFunction>,
}

#[derive(Default)]
pub(crate) struct EventModel {
    handlers: Vec<Handler>,
    local_handlers: Vec<Handler>,
    incomplete_path: Option<PathBuf>,
    state_tables: StateTables,
}

impl EventModel {
    pub(crate) fn handlers(&self) -> &[Handler] {
        &self.handlers
    }

    pub(crate) fn local_handlers(&self) -> &[Handler] {
        &self.local_handlers
    }

    pub(crate) fn state_tables(&self) -> &StateTables {
        &self.state_tables
    }

    pub(crate) fn incomplete_path(&self) -> Option<&Path> {
        self.incomplete_path.as_deref()
    }
}

struct HandlerContext {
    path: PathBuf,
    helpers: HashMap<String, FunctionBody>,
    core_aliases: HashMap<String, String>,
    local_names: HashSet<String>,
    globals: Rc<GlobalFunctions>,
    line: usize,
    column: usize,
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
            // `...` holds the arguments past the named ones.
            Parameter::Ellipsis(_) => Some(HandlerParameter {
                name: String::from("..."),
                trust: parameter_trust(signature, index),
            }),
            _ => None,
        })
        .collect();
    Handler {
        event_name,
        kind,
        parameters,
        body,
        helpers: context.helpers,
        core_aliases: context.core_aliases,
        local_names: context.local_names,
        globals: context.globals,
        path: context.path,
        line: context.line,
        column: context.column,
        restricted_command: signature == HandlerSignature::Command { restricted: true },
    }
}

fn parameter_trust(signature: HandlerSignature, index: usize) -> ParameterTrust {
    match (signature, index) {
        (HandlerSignature::SourcePayloadCallback, 0)
        | (HandlerSignature::SourceReplyPayloadCallback, 0)
        | (HandlerSignature::Command { .. }, 0) => ParameterTrust::TrustedSource,
        (HandlerSignature::SourceReplyPayloadCallback, 1) => ParameterTrust::Callback,
        (HandlerSignature::Network, _)
        | (HandlerSignature::SourcePayloadCallback, _)
        | (HandlerSignature::SourceReplyPayloadCallback, _)
        | (HandlerSignature::Command { .. }, _) => ParameterTrust::ClientControlled,
    }
}
