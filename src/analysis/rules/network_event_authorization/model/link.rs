use std::rc::Rc;

use crate::analysis::Resource;
use crate::policy::Policy;

use super::{
    EventModel, HandlerContext, HandlerKind, build_handler, build_handler_with_signature,
    collector::{EventCollector, Registration, paths_compatible},
    sources::ordered_server_sources,
};

impl EventModel {
    #[cfg(test)]
    pub(crate) fn from_resource(resource: &Resource) -> Self {
        Self::from_resource_with_policy(resource, &Policy::default())
    }

    pub(crate) fn from_resource_with_policy(resource: &Resource, policy: &Policy) -> Self {
        let mut collector =
            EventCollector::with_contracts(policy.callbacks(), policy.core_objects());
        let sources = ordered_server_sources(resource);
        let state_tables = super::StateTables::collect(sources.iter().copied());
        let source_events = sources
            .into_iter()
            .map(|source| collector.collect_source(source))
            .collect::<Vec<_>>();
        let globals = Rc::new(collector.global_functions());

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
            incomplete_path: collector.incomplete_path().cloned(),
            state_tables,
            ..Self::default()
        };
        for source in source_events {
            for registration in source.registrations {
                match registration {
                    Registration::Network {
                        event_name,
                        handler,
                        helpers,
                        core_aliases,
                        local_names,
                        line,
                        column,
                        ..
                    } => {
                        if let Some(handler) = handler {
                            model.handlers.push(build_handler(
                                event_name,
                                HandlerKind::NetworkEvent,
                                handler,
                                HandlerContext {
                                    path: source.path.clone(),
                                    helpers,
                                    core_aliases,
                                    local_names,
                                    globals: Rc::clone(&globals),
                                    line,
                                    column,
                                },
                            ));
                        }
                    }
                    Registration::Callback {
                        event_name,
                        signature,
                        handler,
                        helpers,
                        core_aliases,
                        local_names,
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
                                HandlerContext {
                                    path: source.path.clone(),
                                    helpers,
                                    core_aliases,
                                    local_names,
                                    globals: Rc::clone(&globals),
                                    line,
                                    column,
                                },
                            ));
                        }
                    }
                    Registration::Handler {
                        event_name,
                        handler,
                        helpers,
                        core_aliases,
                        local_names,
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
                            HandlerContext {
                                path: source.path.clone(),
                                helpers,
                                core_aliases,
                                local_names,
                                globals: Rc::clone(&globals),
                                line,
                                column,
                            },
                        ));
                    }
                }
            }
        }
        model
    }
}
