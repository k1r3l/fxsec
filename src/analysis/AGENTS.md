# Analysis Module Guidelines

## Analysis Model

This module defines the analyzer's shared data model and rule interface. `Workspace` groups resources; each `Resource` exposes parsed Lua files, manifests, execution-side information, and bounded access to its indexed files through `read_file_limited`. Rules implement `Rule::metadata` and `Rule::analyze`, returning `Finding` values with a stable rule ID, severity, message, and source location. Keep parsing and workspace discovery in `frontend/` and `workspace/`; analysis consumes their prepared models.

## Implementation Conventions

Place cross-rule Lua helpers in `lua.rs` and shared resource or manifest behavior in `resource.rs`. Static helpers should return unresolved results for unsupported or dynamic expressions instead of guessing. Use resource APIs and their size limits when reading files inside scanned resources; configuration inputs follow the API that owns them. Preserve stable metadata fields because CLI and structured report output expose them.

## Tests

Add focused unit tests in the implementation module using descriptive `snake_case` names. Cover both findings and clean or unsupported inputs. Use `cargo test` from the repository root to run analysis tests with the full suite.
