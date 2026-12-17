# Test fixtures

These are synthetic inputs for fxsec, not FiveM resources to deploy. No third-party source is included.

- `positive/test_events.lua`: annotated FXSEC004 cases. The test harness scans each case separately. Cases tagged `gap=<id>` state the correct result for a known gap; the harness requires that they still miss it, so closing a gap fails the case until its tag is removed.
- `positive/fxsec_events_test/`: server, shared, and client scripts for manifest and CLI tests.
- `positive/test_loaders.lua`: FXSEC001 cases with inert payloads and local FiveM stubs.
- `positive/fxmanifest.lua`: FXSEC002 manifest paths, including intentional exposure cases.
- `positive/fxsec_secrets_test/` and `negative/fxsec_secrets_server_only/`: FXSEC003 cases with fake credentials and webhook URLs.
- `negative/test_parser_invalid.lua`: deliberately invalid Lua for parser diagnostics.
