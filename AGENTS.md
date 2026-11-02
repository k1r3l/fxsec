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
