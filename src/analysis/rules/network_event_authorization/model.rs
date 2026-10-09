use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};

use full_moon::{
    ast::{Expression, FunctionBody, FunctionCall, LocalAssignment, LocalFunction, Parameter, Var},
    node::Node,
    visitors::Visitor,
};

use crate::analysis::{
    ExecutionSide, Resource, SourceFile,
    lua::{call_arguments, call_string_argument, constant_string, static_call_target},
};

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
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
}

#[derive(Default)]
pub(crate) struct EventModel {
    handlers: Vec<Handler>,
    local_handlers: Vec<Handler>,
}

impl EventModel {
    pub(crate) fn from_resource(resource: &Resource) -> Self {
        let source_events = resource
            .files()
            .iter()
            .filter(|source| {
                matches!(
                    source.execution_side(),
                    ExecutionSide::Server | ExecutionSide::Shared
                )
            })
            .map(collect_source_events)
            .collect::<Vec<_>>();

        let registered_events = source_events
            .iter()
            .flat_map(|source| source.registrations.iter())
            .filter_map(|registration| match registration {
                Registration::Network { event_name, .. } => Some(event_name.clone()),
                Registration::Callback { .. } | Registration::Handler { .. } => None,
            })
            .collect::<HashSet<_>>();

        let mut model = Self::default();
        for source in source_events {
            for registration in source.registrations {
                match registration {
                    Registration::Network {
                        event_name,
                        handler,
                        line,
                        column,
                    } => {
                        if let Some(handler) = resolve_handler(handler, &source.functions) {
                            model.handlers.push(build_handler(
                                event_name,
                                HandlerKind::NetworkEvent,
                                handler,
                                source.path.clone(),
                                line,
                                column,
                            ));
                        }
                    }
                    Registration::Callback {
                        event_name,
                        signature,
                        handler,
                        line,
                        column,
                    } => {
                        if let Some(handler) = resolve_handler(handler, &source.functions) {
                            model.handlers.push(build_handler_with_signature(
                                event_name,
                                HandlerKind::Callback,
                                signature,
                                handler,
                                source.path.clone(),
                                line,
                                column,
                            ));
                        }
                    }
                    Registration::Handler {
                        event_name,
                        handler,
                        line,
                        column,
                    } => {
                        let Some(handler) = resolve_handler(handler, &source.functions) else {
                            continue;
                        };
                        let target = if registered_events.contains(&event_name) {
                            &mut model.handlers
                        } else {
                            &mut model.local_handlers
                        };
                        target.push(build_handler(
                            event_name,
                            HandlerKind::NetworkEvent,
                            handler,
                            source.path.clone(),
                            line,
                            column,
                        ));
                    }
                }
            }
        }
        model
    }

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
}

#[derive(Clone, Copy)]
enum HandlerSignature {
    Network,
    OxLibCallback,
    QbCoreCallback,
}

#[derive(Clone, Copy)]
enum RegistrationSpec {
    Network {
        target: &'static str,
    },
    Callback {
        target: &'static str,
        signature: HandlerSignature,
    },
}

const REGISTRATION_SPECS: [RegistrationSpec; 4] = [
    RegistrationSpec::Network {
        target: "RegisterNetEvent",
    },
    RegistrationSpec::Network {
        target: "RegisterServerEvent",
    },
    RegistrationSpec::Callback {
        target: "lib.callback.register",
        signature: HandlerSignature::OxLibCallback,
    },
    RegistrationSpec::Callback {
        target: "QBCore.Functions.CreateCallback",
        signature: HandlerSignature::QbCoreCallback,
    },
];

struct SourceEvents {
    path: PathBuf,
    functions: HashMap<String, FunctionBody>,
    registrations: Vec<Registration>,
}

enum Registration {
    Network {
        event_name: String,
        handler: Option<HandlerReference>,
        line: usize,
        column: usize,
    },
    Callback {
        event_name: String,
        signature: HandlerSignature,
        handler: Option<HandlerReference>,
        line: usize,
        column: usize,
    },
    Handler {
        event_name: String,
        handler: Option<HandlerReference>,
        line: usize,
        column: usize,
    },
}

enum HandlerReference {
    Inline(Box<FunctionBody>),
    Named(String),
}

fn collect_source_events(source: &SourceFile) -> SourceEvents {
    let mut collector = EventCollector {
        path: source.path().to_path_buf(),
        ..EventCollector::default()
    };
    collector.visit_ast(source.ast());
    SourceEvents {
        path: collector.path,
        functions: collector.functions,
        registrations: collector.registrations,
    }
}

#[derive(Default)]
struct EventCollector {
    path: PathBuf,
    constants: HashMap<String, String>,
    functions: HashMap<String, FunctionBody>,
    registrations: Vec<Registration>,
}

impl Visitor for EventCollector {
    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        for (name, expression) in assignment
            .names()
            .iter()
            .zip(assignment.expressions().iter())
        {
            let name = name.token().to_string();
            if let Some(value) = constant_string(expression) {
                self.constants.insert(name, value);
            } else if let Expression::Function(body) = expression {
                self.functions.insert(name, body.body().clone());
            }
        }
    }

    fn visit_local_function(&mut self, function: &LocalFunction) {
        self.functions
            .insert(function.name().token().to_string(), function.body().clone());
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Some(target) = static_call_target(call) else {
            return;
        };
        let position = call.start_position().unwrap_or_default();
        let line = position.line();
        let column = position.character();

        if target == "AddEventHandler" {
            if let Some(event_name) = self.event_name(call) {
                self.registrations.push(Registration::Handler {
                    event_name,
                    handler: self.handler_argument(call, 1),
                    line,
                    column,
                });
            }
            return;
        }

        for spec in REGISTRATION_SPECS {
            match spec {
                RegistrationSpec::Network {
                    target: known_target,
                } if known_target == target => {
                    if let Some(event_name) = self.event_name(call) {
                        self.registrations.push(Registration::Network {
                            event_name,
                            handler: self.handler_argument(call, 1),
                            line,
                            column,
                        });
                    }
                    return;
                }
                RegistrationSpec::Callback {
                    target: known_target,
                    signature,
                } if known_target == target => {
                    if let Some(event_name) = self.event_name(call) {
                        self.registrations.push(Registration::Callback {
                            event_name,
                            signature,
                            handler: self.handler_argument(call, 1),
                            line,
                            column,
                        });
                    }
                    return;
                }
                RegistrationSpec::Network { .. } | RegistrationSpec::Callback { .. } => {}
            }
        }
    }
}

impl EventCollector {
    fn event_name(&self, call: &FunctionCall) -> Option<String> {
        call_string_argument(call, 0).or_else(|| {
            let expression = call_arguments(call).into_iter().next()?;
            let Expression::Var(Var::Name(name)) = expression else {
                return None;
            };
            self.constants.get(&name.token().to_string()).cloned()
        })
    }

    fn handler_argument(&self, call: &FunctionCall, index: usize) -> Option<HandlerReference> {
        match call_arguments(call).get(index)? {
            Expression::Function(body) => {
                Some(HandlerReference::Inline(Box::new(body.body().clone())))
            }
            Expression::Var(Var::Name(name)) => {
                Some(HandlerReference::Named(name.token().to_string()))
            }
            _ => None,
        }
    }
}

fn resolve_handler(
    handler: Option<HandlerReference>,
    functions: &HashMap<String, FunctionBody>,
) -> Option<FunctionBody> {
    match handler? {
        HandlerReference::Inline(body) => Some(*body),
        HandlerReference::Named(name) => functions.get(&name).cloned(),
    }
}

fn build_handler(
    event_name: String,
    kind: HandlerKind,
    body: FunctionBody,
    path: PathBuf,
    line: usize,
    column: usize,
) -> Handler {
    build_handler_with_signature(
        event_name,
        kind,
        HandlerSignature::Network,
        body,
        path,
        line,
        column,
    )
}

fn build_handler_with_signature(
    event_name: String,
    kind: HandlerKind,
    signature: HandlerSignature,
    body: FunctionBody,
    path: PathBuf,
    line: usize,
    column: usize,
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
        path,
        line,
        column,
    }
}

fn parameter_trust(signature: HandlerSignature, index: usize) -> ParameterTrust {
    match (signature, index) {
        (HandlerSignature::OxLibCallback, 0) | (HandlerSignature::QbCoreCallback, 0) => {
            ParameterTrust::TrustedSource
        }
        (HandlerSignature::QbCoreCallback, 1) => ParameterTrust::Callback,
        (HandlerSignature::Network, _)
        | (HandlerSignature::OxLibCallback, _)
        | (HandlerSignature::QbCoreCallback, _) => ParameterTrust::ClientControlled,
    }
}
