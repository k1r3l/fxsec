//! Known FXSEC004 gaps, listed in `.tmp/FLOW_LIMITATIONS.md`. Each test
//! states the correct result for a pattern the analyzer does not handle yet
//! and is ignored with the gap's number. Closing a gap removes its `ignore`,
//! and the test becomes a regression. Run them with
//! `cargo test --test known_gaps -- --ignored`.

use std::path::PathBuf;

use fxsec::{
    analysis::{
        Finding, Resource, ResourceManifest, Rule, Severity, SourceFile,
        rules::InsecureNetworkEventRule,
    },
    frontend::lua::parse_source,
};

fn findings(source: &str) -> Vec<Finding> {
    let root = PathBuf::from("known_gap");
    let path = "server/main.lua";
    let resource = Resource::new(
        root.clone(),
        vec![SourceFile::new(
            root.join(path),
            parse_source(source)
                .expect("known gap fixture must parse")
                .ast,
        )],
    )
    .with_manifests(vec![ResourceManifest::new(
        root.clone(),
        root.join("fxmanifest.lua"),
        parse_source(&format!("server_script '{path}'"))
            .expect("test manifest must parse")
            .ast,
    )]);
    InsecureNetworkEventRule.analyze(&resource)
}

/// The 1-based line of the first line of `source` that contains `needle`.
fn line_of(source: &str, needle: &str) -> usize {
    source
        .lines()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("`{needle}` is not in the fixture"))
        + 1
}

/// Asserts a finding of at least `minimum` on the line containing `needle`,
/// other than one of category `besides`, which the analyzer already reports
/// there for another reason.
fn expect_finding(source: &str, needle: &str, minimum: Severity, besides: Option<&str>) {
    let line = line_of(source, needle);
    let findings = findings(source);
    assert!(
        findings.iter().any(|finding| {
            finding.location.line == line
                && finding.severity >= minimum
                && besides.is_none_or(|category| !finding.message.contains(category))
        }),
        "expected a finding of at least {minimum:?} on line {line}; got {findings:#?}"
    );
}

#[test]
#[ignore = "gap 0: client data passed to an unresolved call is silently clean"]
fn gap_0_unresolved_call_is_noted() {
    let source = include_str!("../fixtures/known_gaps/0_unresolved_call.lua");
    expect_finding(source, "SomeFrameworkPay(", Severity::Info, None);
}

#[test]
#[ignore = "gap 1.1: closures passed to calls are not analyzed"]
fn gap_1_1_sink_in_database_callback() {
    let source = include_str!("../fixtures/known_gaps/1_1_db_callback.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.1: closures passed to calls are not analyzed"]
fn gap_1_1_sink_in_deferred_closure() {
    let source = include_str!("../fixtures/known_gaps/1_1_set_timeout.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.1: client callback replies are not client data"]
fn gap_1_1_client_callback_reply_is_client_data() {
    let source = include_str!("../fixtures/known_gaps/1_1_client_callback_result.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.2: module table helpers are not followed"]
fn gap_1_2_module_field_helper() {
    let source = include_str!("../fixtures/known_gaps/1_2_module_field.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.2: module table helpers are not followed"]
fn gap_1_2_module_method_helper() {
    let source = include_str!("../fixtures/known_gaps/1_2_module_method.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.3: TriggerEvent to a local handler drops client data"]
fn gap_1_3_trigger_event_to_local_handler() {
    let source = include_str!("../fixtures/known_gaps/1_3_trigger_event.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.3: the resource's own exports are not followed"]
fn gap_1_3_own_export() {
    let source = include_str!("../fixtures/known_gaps/1_3_own_export.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.4: RegisterCommand handlers are not analyzed"]
fn gap_1_4_unrestricted_command() {
    let source = include_str!("../fixtures/known_gaps/1_4_register_command.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 1.4: RegisterCommand handlers are not analyzed"]
fn gap_1_4_console_branch_does_not_guard_players() {
    let source = include_str!("../fixtures/known_gaps/1_4_console_polarity.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}

#[test]
#[ignore = "gap 2.1: player and entity natives are not sinks"]
fn gap_2_1_client_weapon() {
    let source = include_str!("../fixtures/known_gaps/2_1_give_weapon.lua");
    expect_finding(source, "GiveWeaponToPed", Severity::High, None);
}

#[test]
#[ignore = "gap 2.1: player and entity natives are not sinks"]
fn gap_2_1_client_chosen_entity() {
    let source = include_str!("../fixtures/known_gaps/2_1_delete_entity.lua");
    expect_finding(source, "DeleteEntity", Severity::Medium, None);
}

#[test]
#[ignore = "gap 2.1: player and entity natives are not sinks"]
fn gap_2_1_client_chosen_model() {
    let source = include_str!("../fixtures/known_gaps/2_1_create_vehicle.lua");
    expect_finding(source, "CreateVehicle", Severity::Medium, None);
}

#[test]
#[ignore = "gap 2.2: source after Wait is still trusted"]
fn gap_2_2_stale_source() {
    let source = include_str!("../fixtures/known_gaps/2_2_stale_source.lua");
    expect_finding(
        source,
        "AddMoney",
        Severity::Medium,
        Some("[unguarded-reward]"),
    );
}

#[test]
#[ignore = "gap 2.4: state bags are not sinks"]
fn gap_2_4_state_bag_from_client() {
    let source = include_str!("../fixtures/known_gaps/2_4_state_bag.lua");
    expect_finding(source, "state:set", Severity::Medium, None);
}

#[test]
#[ignore = "gap 3.1: state shared across events is not modeled"]
fn gap_3_1_guarded_start_protects_the_finish() {
    let source = include_str!("../fixtures/known_gaps/3_1_cross_event_state.lua");
    let findings = findings(source);
    assert!(
        !findings
            .iter()
            .any(|finding| finding.message.contains("[unguarded-reward]")),
        "{findings:#?}"
    );
}

#[test]
#[ignore = "gap 4: varargs are not client data"]
fn gap_4_varargs() {
    let source = include_str!("../fixtures/known_gaps/4_varargs.lua");
    expect_finding(source, "AddMoney", Severity::Critical, None);
}
