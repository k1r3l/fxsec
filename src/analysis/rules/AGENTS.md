# Rule Implementation Guidelines

## Rule Organization

Each top-level file implements a registered rule through the shared `Rule` trait. Keep rule-specific helpers and tests with that rule. Larger analyses may use a child module, as `dynamic_code_execution/` and `network_event_authorization/` do. Register new default rules in `src/analysis/rule.rs` and export public rule types from this directory's `mod.rs` when needed.

Current rule ownership:

- `dynamic_code_execution.rs`: FXSEC001, dynamic Lua loading and command execution.
- `insecure_fxmanifest.rs`: FXSEC002, exposure through manifest entries.
- `client_exposed_secrets.rs`: FXSEC003, credentials in client-downloadable files.
- `network_event_authorization.rs` and `network_event_authorization/`: FXSEC004, authorization of network event handlers and validation of configurable cooldown policies. Ordinary gameplay events do not require ACE; evaluate server-side business conditions, such as successful payment before an item grant, according to the rule's modeled semantics.

## Detection and Regression Tests

Use the relevant parsed AST, manifest model, execution-side classification, and bounded resource-file APIs as evidence. Treat unresolved dynamic behavior conservatively; do not infer that an unrecognized expression is safe. Preserve rule IDs, slugs, and output meaning unless the change intentionally updates the report contract.

Add positive and clean or negative cases beside the rule implementation. Many cases are inline unit tests; shared resource fixtures live in `fixtures/positive/` and `fixtures/negative/`. FXSEC001 cases are in `positive/test_loaders.lua`, FXSEC004 cases are annotated with `-- @case` in `positive/test_events.lua`, and FXSEC002/003 also use manifest or resource fixtures. Update corpus expectations only when the intended semantic behavior changes, with documented justification. Never modify expected results solely to accommodate an implementation defect. Run `cargo test` from the repository root for validation.

## FXSEC004 Regression Test Integrity

When modifying FXSEC004, add regression cases for the intended behavior. Change existing expected results only when the semantic change is deliberate, justified, and documented. Never weaken assertions merely to make tests pass.

## Analysis Integrity

Before adding framework API recognition, identify the API contract and test both matching and unrelated calls. Keep framework-specific behavior explicit; do not add hardcoded resource names or fixture-driven heuristics to the generic analysis.

Fix false positives and false negatives by identifying their underlying semantic cause. Prefer generalizable solutions supported by positive and negative regression tests over case-specific patches.

Do not weaken existing detection guarantees to accommodate new behavior without explicitly documenting the trade-off.
