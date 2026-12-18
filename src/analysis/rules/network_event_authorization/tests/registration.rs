//! The event model: which handlers are registered for network events, through
//! aliases, local functions, loops, branches and files.

use super::*;

#[test]
fn models_net_events_callbacks_and_split_handlers() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local NAME = 'constant:' .. 'event'
                local function named(amount) end
                RegisterNetEvent(NAME, named)
                RegisterNetEvent('split:event')
                AddEventHandler('split:event', function(amount) end)
                RegisterServerEvent('legacy:event', function(amount) end)
                lib.callback.register('ox:event', function(source, amount) end)
                QBCore.Functions.CreateCallback('qb:event', function(source, cb, amount) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);
    let names = model
        .handlers()
        .iter()
        .map(|handler| handler.event_name.as_str())
        .collect::<Vec<_>>();

    assert_eq!(
        names,
        [
            "constant:event",
            "split:event",
            "legacy:event",
            "ox:event",
            "qb:event"
        ]
    );
    assert_eq!(model.local_handlers().len(), 0);
    assert_eq!(
        model.handlers()[3]
            .parameters
            .iter()
            .map(|parameter| parameter.trust)
            .collect::<Vec<_>>(),
        [
            ParameterTrust::TrustedSource,
            ParameterTrust::ClientControlled
        ]
    );
    assert_eq!(
        model.handlers()[4]
            .parameters
            .iter()
            .map(|parameter| parameter.trust)
            .collect::<Vec<_>>(),
        [
            ParameterTrust::TrustedSource,
            ParameterTrust::Callback,
            ParameterTrust::ClientControlled,
        ]
    );
    assert_eq!(model.handlers()[2].kind, HandlerKind::NetworkEvent);
    assert_eq!(model.handlers()[3].kind, HandlerKind::Callback);
}

#[test]
fn resolves_constants_and_named_handlers_at_their_lexical_binding() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local event_name = 'outer:event'
                local function handler(outer_value) end
                do
                    local event_name = 'inner:event'
                    local function handler(inner_value) end
                end
                RegisterNetEvent(event_name, handler)

                local stale_name = 'stale:event'
                stale_name = get_dynamic_event_name()
                handler = get_dynamic_handler()
                RegisterNetEvent(stale_name, handler)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "outer:event");
    assert_eq!(model.handlers()[0].parameters[0].name, "outer_value");
}

#[test]
fn resolves_registration_aliases_and_invalidates_reassigned_aliases() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register = lib.callback.register
                register('alias:callback', function(source, amount) end)
                register = get_dynamic_registration()
                register('stale:callback', function(source, amount) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "alias:callback");
    assert_eq!(model.handlers()[0].kind, HandlerKind::Callback);
    assert_eq!(
        model.handlers()[0].parameters[1].trust,
        ParameterTrust::ClientControlled
    );
}

#[test]
fn resolves_a_local_alias_and_handler_initialized_after_declaration() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register
                local handler
                register = RegisterNetEvent
                handler = function(amount) end
                register('late:init', handler)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "late:init");
    assert_eq!(model.handlers()[0].parameters[0].name, "amount");
}

#[test]
fn ignores_locally_shadowed_registration_apis() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local RegisterNetEvent
                local AddEventHandler = function() end
                local lib = {}
                local QBCore = {}

                RegisterNetEvent('shadowed:net', function(value) end)
                AddEventHandler('shadowed:handler', function(value) end)
                lib.callback.register('shadowed:ox', function(source, value) end)
                QBCore.Functions.CreateCallback('shadowed:qb', function(source, cb, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert!(model.local_handlers().is_empty());
}

#[test]
fn registration_aliases_require_unshadowed_native_roots() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local RegisterNetEvent = function() end
                local lib = {}
                local QBCore = {}
                local AddEventHandler = function() end
                local net = RegisterNetEvent
                local ox = lib.callback.register
                local qb = QBCore.Functions.CreateCallback
                local handler = AddEventHandler
                net('fake:net', function(value) end)
                ox('fake:ox', function(source, value) end)
                qb('fake:qb', function(source, cb, value) end)
                handler('fake:handler', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert!(model.local_handlers().is_empty());
}

#[test]
fn uninitialized_local_callback_root_blocks_alias_provenance() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local lib
                local register = lib.callback.register
                register('fake:nil-root', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn local_declaration_rhs_resolves_before_new_locals_take_scope() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local lib, register = {}, lib.callback.register
                register('real:prior-global', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:prior-global");
    assert_eq!(model.handlers()[0].kind, HandlerKind::Callback);
}

#[test]
fn parallel_assignment_preserves_prior_registration_alias_value() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register = RegisterNetEvent
                local previous
                register, previous = function() end, register
                previous('real:parallel', function(value) end)
                register('fake:parallel', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:parallel");
}

#[test]
fn local_initializer_calls_run_before_the_new_binding_enters_scope() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local RegisterNetEvent = (function()
                    RegisterNetEvent('real:local-rhs', function(value) end)
                    return function() end
                end)()
                RegisterNetEvent('fake:after-rhs', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:local-rhs");
}

#[test]
fn assignment_rhs_calls_run_before_the_old_binding_is_replaced() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                RegisterNetEvent = (function()
                    RegisterNetEvent('real:assignment-rhs', function(value) end)
                    return function() end
                end)()
                RegisterNetEvent('fake:after-assignment', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:assignment-rhs");
}

#[test]
fn aliases_capture_unshadowed_natives_before_later_shadowing() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register = RegisterNetEvent
                local callback = lib.callback.register
                do
                    local RegisterNetEvent = function() end
                    local lib = {}
                    register('real:net', function(value) end)
                    callback('real:callback', function(source, value) end)
                end
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 2);
    assert_eq!(model.handlers()[0].event_name, "real:net");
    assert_eq!(model.handlers()[1].event_name, "real:callback");
    assert_eq!(model.handlers()[1].kind, HandlerKind::Callback);
}

#[test]
fn registration_in_a_called_local_function_is_reachable() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function initialize()
                    RegisterNetEvent('called:registration', function(value) end)
                end
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "called:registration");
}

#[test]
fn nine_deep_static_local_chain_reaches_registration() {
    let mut source = String::from(
        "local function f9() RegisterNetEvent('deep:chain', function(value) end) end\n",
    );
    for index in (1..9).rev() {
        source.push_str(&format!("local function f{index}() f{}() end\n", index + 1));
    }
    source.push_str("f1()\n");
    let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn nested_same_named_functions_are_distinct_call_targets() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function initialize()
                    local function initialize()
                        RegisterNetEvent('real:nested-name', function(value) end)
                    end
                    initialize()
                end
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:nested-name");
}

#[test]
fn statically_known_call_arguments_bind_local_parameters() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function initialize(name, register, handler)
                    register(name, handler)
                end
                initialize('real:parameters', RegisterNetEvent, function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:parameters");
    assert_eq!(model.handlers()[0].parameters[0].name, "value");
}

#[test]
fn repeated_static_calls_respect_the_model_work_budget() {
    let mut source = String::from(
        "local function initialize() RegisterNetEvent('bounded:work', function(value) end) end\n",
    );
    source.push_str(&"initialize()\n".repeat(6_000));
    let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);
    let model = super::model::EventModel::from_resource(&resource);

    assert!(!model.handlers().is_empty());
    assert!(model.handlers().len() < 6_000);
}

#[test]
fn exhausted_budget_reports_incomplete_analysis_without_local_only_claim() {
    let mut source = String::from("AddEventHandler('late:event', function(value) end)\n");
    source.push_str(&"local ignored = 1\n".repeat(10_100));
    source.push_str("RegisterNetEvent('late:event')\n");
    let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.incomplete_path().is_some());
    assert_eq!(model.local_handlers().len(), 1);
    let findings = InsecureNetworkEventRule.analyze(&resource);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Info);
    assert!(findings[0].message.contains("[analysis-incomplete]"));
    assert!(!findings[0].message.contains("local-only"));
    assert_eq!(
        findings[0].location.path,
        PathBuf::from("fixture/server/events.lua")
    );
}

#[test]
fn complete_model_does_not_report_incomplete_analysis() {
    let resource = resource_with_source(
        "server/events.lua",
        "RegisterNetEvent('safe:event', function(value) end)",
        ExecutionSide::Server,
    );

    assert!(
        super::model::EventModel::from_resource(&resource)
            .incomplete_path()
            .is_none()
    );
    assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
}

#[test]
fn exhausted_budget_between_loop_iterations_reports_incomplete_analysis() {
    let mut source = "local ignored = 1\n".repeat(9_997);
    source.push_str(
        "for index = 1, 2 do\n  state = index\n  RegisterNetEvent('loop:event', function(value) end)\nend\n",
    );
    let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);

    let findings = InsecureNetworkEventRule.analyze(&resource);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Info);
    assert!(findings[0].message.contains("[analysis-incomplete]"));
}

#[test]
fn exhausted_local_call_depth_reports_incomplete_analysis() {
    let mut source = String::from(
        "local function f17() RegisterNetEvent('deep:event', function(value) end) end\n",
    );
    for index in (1..17).rev() {
        source.push_str(&format!("local function f{index}() f{}() end\n", index + 1));
    }
    source.push_str("f1()\n");
    let resource = resource_with_source("server/events.lua", &source, ExecutionSide::Server);

    let findings = InsecureNetworkEventRule.analyze(&resource);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Info);
    assert!(findings[0].message.contains("[analysis-incomplete]"));
}

#[test]
fn a_local_call_uses_its_callee_before_body_reassignment() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register
                register = function()
                    register = RegisterNetEvent
                end
                register('fake:current', function(value) end)
                register('real:next', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:next");
}

#[test]
fn called_local_function_uses_its_definition_scope() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function initialize()
                    RegisterNetEvent('real:closure', function(value) end)
                end
                do
                    local RegisterNetEvent = function() end
                    initialize()
                end
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:closure");
}

#[test]
fn called_local_function_does_not_see_later_local_api_binding() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function initialize()
                    RegisterNetEvent('real:before-local', function(value) end)
                end
                local RegisterNetEvent = function() end
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:before-local");
}

#[test]
fn shadowed_thread_api_does_not_make_a_callback_reachable() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local CreateThread = function() end
                CreateThread(function()
                    RegisterNetEvent('fake:thread', function(value) end)
                end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn global_reassignment_invalidates_native_registration_provenance() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                RegisterNetEvent = function() end
                AddEventHandler = function() end
                lib = {}
                QBCore = {}
                RegisterNetEvent('fake:net', function(value) end)
                AddEventHandler('fake:handler', function(value) end)
                lib.callback.register('fake:ox', function(source, value) end)
                QBCore.Functions.CreateCallback('fake:qb', function(source, cb, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert!(model.local_handlers().is_empty());
}

#[test]
fn global_function_declaration_shadows_native_registration() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                function RegisterNetEvent() end
                RegisterNetEvent('fake:declaration', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn called_local_function_sees_later_global_api_reassignment() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function initialize()
                    RegisterNetEvent('fake:late-global', function(value) end)
                end
                RegisterNetEvent = function() end
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn escaped_closure_with_shadowed_native_is_not_attributed_to_native() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local initialize
                do
                    local RegisterNetEvent = function() end
                    initialize = function()
                        RegisterNetEvent('fake:escaped', function(value) end)
                    end
                end
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn escaped_closure_preserves_its_captured_registration_alias() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local initialize
                do
                    local register = RegisterNetEvent
                    initialize = function()
                        register('real:escaped', function(value) end)
                    end
                end
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:escaped");
}

#[test]
fn escaped_closure_sees_captured_reassignment_before_scope_exit() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local initialize
                do
                    local register = RegisterNetEvent
                    initialize = function()
                        register('fake:escaped-reassigned', function(value) end)
                    end
                    register = function() end
                end
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn escaped_closure_updates_captured_binding_between_calls() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local initialize
                do
                    local register = RegisterNetEvent
                    initialize = function()
                        register('real:first-call', function(value) end)
                        register = function() end
                    end
                end
                initialize()
                initialize()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:first-call");
}

#[test]
fn callback_field_replacement_invalidates_later_direct_and_alias_calls() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local captured = lib.callback.register
                lib.callback.register = function() end
                lib.callback.register('fake:direct', function(source, value) end)
                local later = lib.callback.register
                later('fake:alias', function(source, value) end)
                captured('real:captured', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:captured");
}

#[test]
fn callback_parent_field_and_declaration_invalidate_native_target() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                QBCore.Functions = {}
                QBCore.Functions.CreateCallback('fake:parent', function(source, cb, value) end)
                function lib.callback.register() end
                lib.callback.register('fake:declaration', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn field_write_on_shadowed_table_does_not_replace_global_native() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                do
                    local lib = { callback = {} }
                    lib.callback.register = function() end
                end
                lib.callback.register('real:global-ox', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:global-ox");
}

#[test]
fn constant_bracket_and_global_environment_writes_invalidate_natives() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                lib.callback['register'] = function() end
                _G.RegisterNetEvent = function() end
                lib.callback.register('fake:bracket', function(source, value) end)
                RegisterNetEvent('fake:global-env', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn constant_bracket_registration_calls_keep_callback_provenance() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                lib.callback['register']('real:bracket-call', function(source, value) end)
                local register = lib.callback['register']
                register('real:bracket-alias', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 2);
    assert!(
        model
            .handlers()
            .iter()
            .all(|handler| handler.kind == HandlerKind::Callback)
    );
}

#[test]
fn locally_constant_bracket_key_resolves_callback_call_and_alias() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local method = 'register'
                lib.callback[method]('real:computed-call', function(source, value) end)
                local callback = lib.callback[method]
                callback('real:computed-alias', function(source, value) end)
                local copied_method = method
                lib.callback[copied_method]('real:copied-key', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 3);
}

#[test]
fn shadowed_computed_key_does_not_resolve_to_native_callback() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local method = 'register'
                do
                    local method = 'other'
                    lib.callback[method]('fake:computed-shadow', function(source, value) end)
                end
                lib.callback[method]('real:computed-outer', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:computed-outer");
}

#[test]
fn table_alias_write_invalidates_the_original_callback_field() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local callback_api = lib.callback
                callback_api.register = function() end
                lib.callback.register('fake:table-alias', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn computed_key_write_to_callback_table_invalidates_native_provenance() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local key = 'register'
                lib.callback[key] = function() end
                lib.callback.register('fake:computed-write', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn computed_key_write_on_shadowed_table_does_not_invalidate_global_native() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                do
                    local lib = { callback = {} }
                    local key = 'register'
                    lib.callback[key] = function() end
                end
                lib.callback.register('real:computed-shadow', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn known_distinct_computed_key_preserves_callback_native() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local key = 'other'
                lib.callback[key] = function() end
                lib.callback.register('real:distinct-key', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn unknown_global_environment_key_invalidates_native_provenance() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                _G[runtime_key] = function() end
                RegisterNetEvent('fake:unknown-global', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn immediately_invoked_function_registration_is_reachable() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                (function()
                    RegisterNetEvent('real:iife', function(value) end)
                end)()
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:iife");
}

#[test]
fn does_not_apply_mutations_from_an_unreachable_local_function() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local event_name = 'reachable:event'
                local handler = function(value) end
                local function initialize_later()
                    event_name = get_dynamic_event_name()
                    handler = get_dynamic_handler()
                end
                RegisterNetEvent(event_name, handler)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "reachable:event");
    assert_eq!(model.handlers()[0].parameters[0].name, "value");
}

#[test]
fn ignores_registration_inside_a_local_function_that_is_not_immediately_executed() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function initialize_later()
                    RegisterNetEvent('unreachable:registration', function(value) end)
                    CreateThread(function()
                        RegisterNetEvent('also-unreachable:registration', function(value) end)
                    end)
                end
                CreateThread(function()
                    RegisterNetEvent('eager:registration', function(value) end)
                end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "eager:registration");
}

#[test]
fn mutually_exclusive_registration_and_handler_are_not_linked() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if use_network then
                    RegisterNetEvent('exclusive:event')
                else
                    AddEventHandler('exclusive:event', function(value) end)
                end
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert_eq!(model.local_handlers().len(), 1);
}

#[test]
fn statically_false_registration_does_not_expose_a_split_handler() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if false then
                    RegisterNetEvent('false:event')
                end
                AddEventHandler('false:event', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert_eq!(model.local_handlers().len(), 1);
}

#[test]
fn registration_before_top_level_branch_return_does_not_expose_later_handler() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if stop_after_registration then
                    RegisterNetEvent('return:event')
                    return
                end
                AddEventHandler('return:event', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert_eq!(model.local_handlers().len(), 1);
}

#[test]
fn registration_before_nested_return_does_not_expose_later_handler() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if enabled then
                    if ready then
                        RegisterNetEvent('nested:return')
                        return
                    end
                end
                AddEventHandler('nested:return', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert_eq!(model.local_handlers().len(), 1);
}

#[test]
fn returned_branch_does_not_change_later_registration_provenance() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if stop then
                    RegisterNetEvent = function() end
                    return
                end
                RegisterNetEvent('reachable:after-return', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "reachable:after-return");
}

#[test]
fn registration_before_all_nested_return_paths_is_local_only_later() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if enabled then
                    RegisterNetEvent('all:return')
                    if ready then return else return end
                end
                AddEventHandler('all:return', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert_eq!(model.local_handlers().len(), 1);
}

#[test]
fn return_inside_called_function_does_not_stop_caller_registration() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function stop_here() return end
                stop_here()
                RegisterNetEvent('caller:continues', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn repeat_condition_uses_locals_from_its_body() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                repeat
                    local RegisterNetEvent = function() end
                until RegisterNetEvent('fake:repeat')
                repeat
                    local register = RegisterNetEvent
                until register('real:repeat', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:repeat");
}

#[test]
fn branch_alias_writes_join_without_source_order_bias() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register = RegisterNetEvent
                if replace then
                    register = function() end
                else
                    register = RegisterNetEvent
                end
                register('uncertain:event', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn conditional_callback_field_replacement_leaves_native_path_possible() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if replace then lib.callback.register = function() end end
                lib.callback.register('possible:callback', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "possible:callback");
}

#[test]
fn callback_field_replaced_on_all_paths_stays_non_native() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if replace then
                    lib.callback.register = function() end
                else
                    lib.callback.register = function() end
                end
                lib.callback.register('fake:all-paths', function(source, value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn conditional_global_replacement_leaves_native_path_possible() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if replace then RegisterNetEvent = function() end end
                RegisterNetEvent('possible:network', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn global_replaced_on_all_paths_stays_non_native() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if replace then
                    RegisterNetEvent = function() end
                else
                    RegisterNetEvent = function() end
                end
                RegisterNetEvent('fake:global-all-paths', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn statically_empty_loops_do_not_register_network_events() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                while false do
                    RegisterNetEvent('while:event')
                end
                for index = 2, 1 do
                    RegisterNetEvent('for:event')
                end
                AddEventHandler('while:event', function(value) end)
                AddEventHandler('for:event', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert_eq!(model.local_handlers().len(), 2);
}

#[test]
fn literal_infinite_loops_without_break_make_later_registration_unreachable() {
    for source in [
        "while true do end\nRegisterNetEvent('unreachable:while', function(value) end)",
        "repeat until false\nRegisterNetEvent('unreachable:repeat', function(value) end)",
    ] {
        let resource = resource_with_source("server/events.lua", source, ExecutionSide::Server);
        let model = super::model::EventModel::from_resource(&resource);
        assert!(model.handlers().is_empty());
    }
}

#[test]
fn break_allows_code_after_a_literal_infinite_loop() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                while true do break end
                RegisterNetEvent('reachable:after-break', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn called_local_function_with_literal_infinite_loop_does_not_return() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function never_returns()
                    while true do end
                end
                never_returns()
                RegisterNetEvent('unreachable:caller', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn scheduled_infinite_loop_does_not_block_top_level_registration() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                CreateThread(function() while true do end end)
                RegisterNetEvent('reachable:after-thread', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn possible_return_from_literal_loop_keeps_caller_reachable() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function maybe_returns()
                    while true do
                        if escape then return end
                    end
                end
                maybe_returns()
                RegisterNetEvent('possible:after-loop', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn numeric_loop_with_unknown_negative_step_may_register() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local step = -1
                for index = 2, 1, step do
                    RegisterNetEvent('dynamic:step', function(value) end)
                end
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "dynamic:step");
}

#[test]
fn numeric_loop_with_literal_negative_step_is_empty_in_opposite_direction() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                for index = 1, 2, -1 do
                    RegisterNetEvent('empty:negative-step')
                end
                AddEventHandler('empty:negative-step', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
    assert_eq!(model.local_handlers().len(), 1);
}

#[test]
fn second_numeric_iteration_uses_alias_bound_by_first() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register = function() end
                for index = 1, 2 do
                    register('second:iteration', function(value) end)
                    register = RegisterNetEvent
                end
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "second:iteration");
}

#[test]
fn break_prevents_a_second_numeric_iteration() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local register = function() end
                for index = 1, 2 do
                    register('fake:after-break', function(value) end)
                    register = RegisterNetEvent
                    break
                end
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn repeated_numeric_iterations_do_not_duplicate_one_registration_site() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                for index = 1, 3 do
                    RegisterNetEvent('one:site', function(value) end)
                end
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn a_conditional_registration_can_expose_a_later_handler() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                if enabled then RegisterNetEvent('maybe:event') end
                AddEventHandler('maybe:event', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert!(model.local_handlers().is_empty());
}

#[test]
fn evaluated_if_condition_can_register_an_event() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function register()
                    RegisterNetEvent('condition:event')
                    return true
                end
                if register() then end
                AddEventHandler('condition:event', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn evaluated_for_bound_can_register_an_event() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function register()
                    RegisterNetEvent('bound:event')
                    return 2
                end
                for index = register(), 1 do end
                AddEventHandler('bound:event', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
}

#[test]
fn local_callee_runs_after_argument_side_effects() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                local function replace_native()
                    RegisterNetEvent = function() end
                end
                local function call_native(ignored)
                    RegisterNetEvent('not:native', function(value) end)
                end
                call_native(replace_native())
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn loop_variable_shadows_registration_native_inside_body() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                for RegisterNetEvent in pairs({ 1 }) do
                    RegisterNetEvent('fake:loop-variable', function(value) end)
                end
                RegisterNetEvent('real:outside-loop', function(value) end)
            "#,
        ExecutionSide::Server,
    );
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:outside-loop");
}

#[test]
fn resolves_split_registration_across_server_files() {
    let root = PathBuf::from("fixture");
    let manifest = ResourceManifest::new(
        root.clone(),
        root.join("fxmanifest.lua"),
        parse_source("server_scripts { 'server/*.lua' }")
            .expect("test manifest should parse")
            .ast,
    );
    let resource = Resource::new(
        root.clone(),
        vec![
            source_file(
                &root,
                "server/register.lua",
                "RegisterNetEvent('cross:file')",
            ),
            source_file(
                &root,
                "server/handler.lua",
                "AddEventHandler('cross:file', function(amount) end)",
            ),
        ],
    )
    .with_manifests(vec![manifest]);
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "cross:file");
    assert!(model.local_handlers().is_empty());
}

#[test]
fn cross_file_global_alias_uses_manifest_script_order() {
    let root = PathBuf::from("fixture");
    let manifest = ResourceManifest::new(
        root.clone(),
        root.join("fxmanifest.lua"),
        parse_source("server_scripts { 'server/first.lua', 'server/second.lua' }")
            .expect("test manifest should parse")
            .ast,
    );
    let resource = Resource::new(
        root.clone(),
        vec![
            source_file(
                &root,
                "server/second.lua",
                "register('real:cross-file-alias', function(value) end)",
            ),
            source_file(&root, "server/first.lua", "register = RegisterNetEvent"),
        ],
    )
    .with_manifests(vec![manifest]);
    let model = super::model::EventModel::from_resource(&resource);

    assert_eq!(model.handlers().len(), 1);
    assert_eq!(model.handlers()[0].event_name, "real:cross-file-alias");
}

#[test]
fn cross_file_native_replacement_invalidates_later_direct_call() {
    let root = PathBuf::from("fixture");
    let manifest = ResourceManifest::new(
        root.clone(),
        root.join("fxmanifest.lua"),
        parse_source("server_scripts { 'server/first.lua', 'server/second.lua' }")
            .expect("test manifest should parse")
            .ast,
    );
    let resource = Resource::new(
        root.clone(),
        vec![
            source_file(
                &root,
                "server/second.lua",
                "lib.callback.register('fake:cross-file', function(source, value) end)",
            ),
            source_file(
                &root,
                "server/first.lua",
                "lib.callback.register = function() end",
            ),
        ],
    )
    .with_manifests(vec![manifest]);
    let model = super::model::EventModel::from_resource(&resource);

    assert!(model.handlers().is_empty());
}

#[test]
fn reports_unregistered_handlers_as_low_confidence_local_only() {
    let resource = resource_with_source(
        "server/events.lua",
        "AddEventHandler('local:event', function(amount) exports.qbx_core:AddMoney(source, 'cash', amount) end)",
        ExecutionSide::Server,
    );
    let findings = InsecureNetworkEventRule.analyze(&resource);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, RULE_ID);
    assert_eq!(findings[0].severity, crate::analysis::Severity::Low);
    assert!(findings[0].message.contains("local:event"));
}

#[test]
fn trusts_callback_source_but_not_callback_payload() {
    let resource = resource_with_source(
        "server/events.lua",
        r#"
                lib.callback.register('pay', function(source, amount)
                    exports.qbx_core:AddMoney(source, 'cash', amount)
                end)
            "#,
        ExecutionSide::Server,
    );

    let findings = InsecureNetworkEventRule.analyze(&resource);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, crate::analysis::Severity::Critical);
    assert!(findings[0].message.contains("[client-value-to-sink]"));
}

#[test]
fn ignores_client_only_event_registrations() {
    let resource = resource_with_source(
        "client/events.lua",
        "RegisterNetEvent('client:event', function(payload) end)",
        ExecutionSide::Client,
    );

    assert!(InsecureNetworkEventRule.analyze(&resource).is_empty());
}

#[test]
fn registers_each_handler_of_a_table_iterated_with_pairs() {
    let names = handler_names(
        r#"
            local handlers = {
                ['shop:buy'] = function(item) end,
                sell = function(item) end,
            }
            for name, handler in pairs(handlers) do
                RegisterNetEvent(name, handler)
            end
        "#,
    );

    assert_eq!(names, ["shop:buy", "sell"]);
}

#[test]
fn a_table_written_after_construction_is_not_iterated_as_known() {
    let names = handler_names(
        r#"
            local handlers = { ['shop:buy'] = function(item) end }
            handlers['shop:buy'] = nil
            for name, handler in pairs(handlers) do
                RegisterNetEvent(name, handler)
            end
        "#,
    );

    assert!(names.is_empty(), "{names:?}");
}

#[test]
fn a_shadowed_pairs_is_not_iterated_as_known() {
    let names = handler_names(
        r#"
            local pairs = function() return function() end end
            local handlers = { ['shop:buy'] = function(item) end }
            for name, handler in pairs(handlers) do
                RegisterNetEvent(name, handler)
            end
        "#,
    );

    assert!(names.is_empty(), "{names:?}");
}

#[test]
fn a_restricted_flag_held_by_a_global_of_another_file_restricts_the_command() {
    let findings = super::findings_for_server_files(&[
        ("server/config.lua", "RestrictCommands = true"),
        (
            "server/commands.lua",
            "RegisterCommand('gun', function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
end, RestrictCommands)",
        ),
    ]);
    assert!(
        !findings
            .iter()
            .any(|finding| finding.message.contains("[missing-authorization]")),
        "{findings:#?}"
    );
}

#[test]
fn a_restricted_flag_that_may_be_false_leaves_the_command_open() {
    for source in [
        "local restricted = true
restricted = false
RegisterCommand('gun', function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
end, restricted)",
        "local restricted = true
if Config.openCommands then restricted = false end
RegisterCommand('gun', function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
end, restricted)",
        "local restricted = 'true'
RegisterCommand('gun', function(source)
    exports.ox_inventory:AddItem(source, 'weapon_pistol', 1)
end, restricted)",
    ] {
        let findings = findings_for(source);
        assert!(
            findings
                .iter()
                .any(|finding| finding.message.contains("[missing-authorization]")),
            "{source}: {findings:#?}"
        );
    }
}
