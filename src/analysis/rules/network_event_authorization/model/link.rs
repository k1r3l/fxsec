use full_moon::visitors::Visitor;

use crate::analysis::Resource;

use super::{
    EventCollector, EventModel, HandlerContext, HandlerKind, Registration, SourceEvents,
    build_handler, build_handler_with_signature, paths_compatible, sources::ordered_server_sources,
};

impl EventModel {
    pub(crate) fn from_resource(resource: &Resource) -> Self {
        let mut collector = EventCollector::default();
        let source_events = ordered_server_sources(resource)
            .into_iter()
            .map(|source| {
                collector.path = source.path().to_path_buf();
                collector.top_level_continues = true;
                collector.top_level_diverges = false;
                collector.visit_ast(source.ast());
                SourceEvents {
                    path: source.path().to_path_buf(),
                    registrations: std::mem::take(&mut collector.registrations),
                    terminal_arms: std::mem::take(&mut collector.terminal_arms),
                }
            })
            .collect::<Vec<_>>();

        let registered_events = source_events
            .iter()
            .flat_map(|source| {
                source
                    .registrations
                    .iter()
                    .map(move |registration| (source, registration))
            })
            .filter_map(|(source, registration)| match registration {
                Registration::Network {
                    event_name, path, ..
                } => Some((
                    event_name.clone(),
                    source.path.clone(),
                    path.clone(),
                    source.terminal_arms.clone(),
                )),
                Registration::Callback { .. } | Registration::Handler { .. } => None,
            })
            .collect::<Vec<_>>();

        let mut model = Self {
            incomplete: collector.truncated,
            ..Self::default()
        };
        for source in source_events {
            for registration in source.registrations {
                match registration {
                    Registration::Network {
                        event_name,
                        handler,
                        helpers,
                        line,
                        column,
                        ..
                    } => {
                        if let Some(handler) = handler {
                            model.handlers.push(build_handler(
                                event_name,
                                HandlerKind::NetworkEvent,
                                handler,
                                HandlerContext::new(source.path.clone(), helpers, line, column),
                            ));
                        }
                    }
                    Registration::Callback {
                        event_name,
                        signature,
                        handler,
                        helpers,
                        line,
                        column,
                        ..
                    } => {
                        if let Some(handler) = handler {
                            model.handlers.push(build_handler_with_signature(
                                event_name,
                                HandlerKind::Callback,
                                signature,
                                handler,
                                HandlerContext::new(source.path.clone(), helpers, line, column),
                            ));
                        }
                    }
                    Registration::Handler {
                        event_name,
                        handler,
                        helpers,
                        path,
                        line,
                        column,
                    } => {
                        let Some(handler) = handler else {
                            continue;
                        };
                        let is_network = registered_events.iter().any(
                            |(name, origin, network_path, terminal_arms)| {
                                name == &event_name
                                    && (origin != &source.path
                                        || (paths_compatible(network_path, &path)
                                            && !terminal_arms.iter().any(|terminal| {
                                                terminal
                                                    .path
                                                    .iter()
                                                    .all(|branch| network_path.contains(branch))
                                                    && (line, column)
                                                        > (terminal.end_line, terminal.end_column)
                                            })))
                            },
                        );
                        let target = if is_network {
                            &mut model.handlers
                        } else {
                            &mut model.local_handlers
                        };
                        target.push(build_handler(
                            event_name,
                            HandlerKind::NetworkEvent,
                            handler,
                            HandlerContext::new(source.path.clone(), helpers, line, column),
                        ));
                    }
                }
            }
        }
        model
    }
}
