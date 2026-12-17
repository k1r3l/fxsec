# Test fixtures

These are synthetic inputs for fxsec, not FiveM resources to deploy. No third-party source is included.

- `positive/test_events.lua`: 72 annotated FXSEC004 cases. The test harness scans each case separately.
- `positive/fxsec_events_test/`: server, shared, and client scripts for manifest and CLI tests.
- `positive/test_loaders.lua`: FXSEC001 cases with inert payloads and local FiveM stubs.
- `positive/fxmanifest.lua`: FXSEC002 manifest paths, including intentional exposure cases.
- `positive/fxsec_secrets_test/` and `negative/fxsec_secrets_server_only/`: FXSEC003 cases with fake credentials and webhook URLs.
- `known_gaps/`: one server script per known FXSEC004 gap. `tests/known_gaps.rs` states the correct result for each and is ignored until the gap is closed; run them with `cargo test --test known_gaps -- --ignored`.
- `negative/test_parser_invalid.lua`: deliberately invalid Lua for parser diagnostics.
