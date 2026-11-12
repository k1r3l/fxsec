# FXSEC

**Static Application Security Testing (SAST) for CfxLua/FiveM resources.**
It scans Lua code used in FiveM resources and reports security issues in the source code and parses Lua into an AST and uses that representation to inspect code structure, resolve local bindings and follow selected data flows. Scanned code is never executed.

## What it checks

FXSEC currently includes four rules:

| Rule         | Description                                                                                                                      |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------- |
| **FXSEC001** | Detects potentially unsafe dynamic code execution, including selected uses of `load`, `loadstring` and related loading patterns. |
| **FXSEC002** | Finds server-side Lua files that may be exposed to clients through `fxmanifest.lua` declarations.                                |
| **FXSEC003** | Detects credentials, including Discord webhooks and Fivemanage API keys, in files distributed to clients.                        |
| **FXSEC004** | Analyzes network events and callbacks for unsafe use of client-controlled data and missing authorization checks.                 |

> FXSEC004 follows selected data flows from client-accessible entry points to sensitive operations. These include money and inventory functions, SQL queries, server commands, HTTP requests and file operations