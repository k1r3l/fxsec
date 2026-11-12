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

> FXSEC004 follows selected data flows from client-accessible entry points to sensitive operations. These include money and inventory functions, SQL queries, server commands, HTTP requests and file operations, it also recognizes certain server-side authorization checks, such as ACE permissions and player permission or role checks.

## Requirements

### Build

Clone the repository and build the release binary:

```bash
git clone https://github.com/k1r3l/FXSEC.git
cd FXSEC
cargo build --release
```

The binary is written to:

```
target/release/fxsec
```

## Usage

Scan a resource:

```bash
fxsec scan ./resources/my-resource
```

List the available rules:

```bash
fxsec rules
```

Choose an output format:

```bash
fxsec scan ./resources/my-resource --format text
fxsec scan ./resources/my-resource --format json
fxsec scan ./resources/my-resource --format sarif
```

Set the severity threshold that causes a scan to fail:

```bash
fxsec scan ./resources/my-resource --fail-on high
```

Findings include the file path, line and column of the reported code.

## Framework & Policies

TODO

## Output

- **Text** for terminal use.
- **JSON** for scripts and other tools.
- **SARIF** for static analysis reporting workflows.

The text output includes source locations so findings can be traced back to the relevant code. JSON and SARIF can be used to process results outside FXSEC.


## License

FXSEC is released under the GNU General Public License v3.0. See [LICENSE](LICENSE) for details.