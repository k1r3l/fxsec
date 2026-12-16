use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use full_moon::ast::{FunctionBody, Parameter};

mod collector;
mod link;
mod registration;
mod sources;
use registration::HandlerSignature;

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
#[allow(
    dead_code,
    reason = "The event-flow component consumes this handler contract after reachability is established."
)]
pub(crate) struct HandlerParameter {
    pub name: String,
    pub trust: ParameterTrust,
}

#[derive(Clone, Debug)]
#[allow(
    dead_code,
    reason = "The event-flow component consumes this handler contract after reachability is established."
)]
pub(crate) struct Handler {
    pub event_name: String,
    pub kind: HandlerKind,
    pub parameters: Vec<HandlerParameter>,
    pub body: FunctionBody,
    pub helpers: HashMap<String, FunctionBody>,
    /// File-level names bound to a framework table under another name when
    /// the handler was registered, mapped to the table's canonical path.
    pub core_aliases: HashMap<String, String>,
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
}

#[derive(Default)]
pub(crate) struct EventModel {
    handlers: Vec<Handler>,
    local_handlers: Vec<Handler>,
    incomplete_path: Option<PathBuf>,
}

impl EventModel {
    #[allow(
        dead_code,
        reason = "The event-flow component consumes reachable handlers after this reachability-only component."
    )]
    pub(crate) fn handlers(&self) -> &[Handler] {
        &self.handlers
    }

    pub(crate) fn local_handlers(&self) -> &[Handler] {
        &self.local_handlers
    }

    pub(crate) fn incomplete_path(&self) -> Option<&Path> {
        self.incomplete_path.as_deref()
    }
}

struct HandlerContext {
    path: PathBuf,
    helpers: HashMap<String, FunctionBody>,
    core_aliases: HashMap<String, String>,
    line: usize,
    column: usize,
}

impl HandlerContext {
    fn new(
        path: PathBuf,
        helpers: HashMap<String, FunctionBody>,
        core_aliases: HashMap<String, String>,
        line: usize,
        column: usize,
    ) -> Self {
        Self {
            path,
            helpers,
            core_aliases,
            line,
            column,
        }
    }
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
            Parameter::Ellipsis(_) => None,
            #[allow(unreachable_patterns)]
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
        path: context.path,
        line: context.line,
        column: context.column,
    }
}

fn parameter_trust(signature: HandlerSignature, index: usize) -> ParameterTrust {
    match (signature, index) {
        (HandlerSignature::SourcePayloadCallback, 0)
        | (HandlerSignature::SourceReplyPayloadCallback, 0) => ParameterTrust::TrustedSource,
        (HandlerSignature::SourceReplyPayloadCallback, 1) => ParameterTrust::Callback,
        (HandlerSignature::Network, _)
        | (HandlerSignature::SourcePayloadCallback, _)
        | (HandlerSignature::SourceReplyPayloadCallback, _) => ParameterTrust::ClientControlled,
    }
}
