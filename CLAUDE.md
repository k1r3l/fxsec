# Repository Guidelines

## Project Structure

`fxsec` is a Rust command-line static analyzer for CfxLua/FiveM resources. Application code is in `src/`: `analysis/` contains rules and findings, `frontend/lua/` parses Lua, `workspace/` discovers and scans resources, and `cli/` handles commands and output. Rust unit tests live beside their modules; integration tests are in `tests/`. Synthetic Lua and manifest inputs are in `fixtures/positive/` and `fixtures/negative/`. Cargo generates build output under `target/`; do not edit it.

## Build, Test, and Run

Use a stable Rust toolchain with Rust 2024 edition support; this repository does not pin an exact toolchain. Run commands from the repository root:

```powershell
cargo run -- scan .\fixtures\positive\fxsec_events_test # Scan the example resource
cargo test                             # Run unit and integration tests
cargo test --test network_event_corpus # Run the annotated FXSEC004 regression corpus
cargo fmt --check                      # Check Rust formatting
cargo clippy --all-targets --all-features -- -D warnings # Lint all targets
```

If formatting fails, run `cargo fmt` and review the changes. If a test or Clippy check fails, fix the reported code or assertion, then rerun the failed command.

## Coding and Testing

Use Rust 2024 conventions and `rustfmt` formatting (4-space indentation). Keep rule-specific logic under `src/analysis/rules/`; add focused unit tests beside the implementation and end-to-end behavior in `tests/`. Test functions use descriptive `snake_case` names. The event corpus in `fixtures/positive/test_events.lua` uses `-- @case` annotations; change its expectations only for a deliberate, justified semantic change to FXSEC004. No coverage threshold is configured.

Fixtures are synthetic analyzer inputs, including inert payloads and fake credentials. Do not deploy them as FiveM resources or replace fake values with real secrets.

## Commits and Pull Requests

Recent commits use short Conventional Commit prefixes such as `feat:` and `fix:` followed by an imperative summary. Keep changes focused. Pull requests should explain behavior changes, link related issues when available, and include the relevant test or fixture results. For CLI output changes, include a representative before/after example.

## Analysis Module Guidelines

### Analysis Model

This module defines the analyzer's shared data model and rule interface. `Workspace` groups resources; each `Resource` exposes parsed Lua files, manifests, execution-side information, and bounded access to its indexed files through `read_file_limited`. Rules implement `Rule::metadata` and `Rule::analyze`, returning `Finding` values with a stable rule ID, severity, message, and source location. Keep parsing and workspace discovery in `frontend/` and `workspace/`; analysis consumes their prepared models.

### Implementation Conventions

Place cross-rule Lua helpers in `lua.rs` and shared resource or manifest behavior in `resource.rs`. Static helpers should return unresolved results for unsupported or dynamic expressions instead of guessing. Use resource APIs and their size limits when reading files inside scanned resources; configuration inputs follow the API that owns them. Preserve stable metadata fields because CLI and structured report output expose them.

### Tests

Add focused unit tests in the implementation module using descriptive `snake_case` names. Cover both findings and clean or unsupported inputs. Use `cargo test` from the repository root to run analysis tests with the full suite.

## Rule Implementation Guidelines

### Rule Organization

Each top-level file implements a registered rule through the shared `Rule` trait. Keep rule-specific helpers and tests with that rule. Larger analyses may use a child module, as `dynamic_code_execution/` and `network_event_authorization/` do. Register new default rules in `src/analysis/rule.rs` and export public rule types from this directory's `mod.rs` when needed.

Current rule ownership:

- `dynamic_code_execution.rs`: FXSEC001, dynamic Lua loading and command execution.
- `insecure_fxmanifest.rs`: FXSEC002, exposure through manifest entries.
- `client_exposed_secrets.rs`: FXSEC003, credentials in client-downloadable files.
- `network_event_authorization.rs` and `network_event_authorization/`: FXSEC004, authorization of network event handlers and validation of configurable cooldown policies. Ordinary gameplay events do not require ACE; evaluate server-side business conditions, such as successful payment before an item grant, according to the rule's modeled semantics.

### Detection and Regression Tests

Use the relevant parsed AST, manifest model, execution-side classification, and bounded resource-file APIs as evidence. Treat unresolved dynamic behavior conservatively; do not infer that an unrecognized expression is safe. Preserve rule IDs, slugs, and output meaning unless the change intentionally updates the report contract.

Add positive and clean or negative cases beside the rule implementation. Many cases are inline unit tests; shared resource fixtures live in `fixtures/positive/` and `fixtures/negative/`. FXSEC001 cases are in `positive/test_loaders.lua`, FXSEC004 cases are annotated with `-- @case` in `positive/test_events.lua`, and FXSEC002/003 also use manifest or resource fixtures. Update corpus expectations only when the intended semantic behavior changes, with documented justification. Never modify expected results solely to accommodate an implementation defect. Run `cargo test` from the repository root for validation.

### FXSEC004 Regression Test Integrity

When modifying FXSEC004, add regression cases for the intended behavior. Change existing expected results only when the semantic change is deliberate, justified, and documented. Never weaken assertions merely to make tests pass.

### Analysis Integrity

Before adding framework API recognition, identify the API contract and test both matching and unrelated calls. Keep framework-specific behavior explicit; do not add hardcoded resource names or fixture-driven heuristics to the generic analysis.

Fix false positives and false negatives by identifying their underlying semantic cause. Prefer generalizable solutions supported by positive and negative regression tests over case-specific patches.

Do not weaken existing detection guarantees to accommodate new behavior without explicitly documenting the trade-off.
