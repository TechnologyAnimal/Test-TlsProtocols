# CLI specification

Status: reconciled 2026-12-04. The executable stays `test-tls-protocols` until a naming decision. New subcommands are implemented in PR-6; the legacy adapter in PR-9.

## Dispatch and compatibility
If `argv[1]` is a known subcommand, the new CLI runs. Otherwise the arguments are parsed as legacy single-dash flags (`-server`, `-port`, `-protocol`, `-format`, `-timeout`, `-ignore-cert`, `-include-cert`, `-include-errors`, `-export-cert`, `-cert-only`, `-concurrent`, `-fips`, `-verbose`, `-input-file`, `-list-protocols`). Legacy flags keep working through an adapter over the new engine. **Incorrect semantics are not preserved** (ADR-008):
- Non-observations print `unknown` (as in the original PowerShell tool) rather than `false`.
- Certificate trust is reported separately from protocol support.
- SSL 3.0 is reported as unsupported by the scanner.

Legacy exit codes are documented as-is until PR-9: `0` success, also on DNS failure (D-11); `1` errors; `2` either `-fips` failure **or** a flag parse error (collision, D-11).

## New subcommands (v0.1)
```sh
test-tls-protocols scan api.example.test --format text
test-tls-protocols scan --targets endpoints.csv --workers 16 --format json --output evidence.json
test-tls-protocols evaluate evidence.json --as-of 2027-03-15 --output assessment.json
test-tls-protocols export evidence.json --format cyclonedx --output cbom.json
test-tls-protocols diff before-assessment.json after-assessment.json
test-tls-protocols version
```
`scan` (not `scan tls`: one protocol family in v0.1). Options:
- Positional `host[:port]` (IPv6 in brackets).
- `--sni`, `--no-sni`, `--ip` (pinned address).
- `--trust-profile` (repeatable: `chrome-root-store`, `system`, `file:<pem>`).
- `--profile`, `--timeout`, `--workers`, `--max-addresses`.
- `--format text|json`, `--output` (default stdout).
- `--fail-on high|medium|low|none` (default `none`).
- `--as-of`.

Targets CSV: UTF-8, header required. Accepts legacy `Server,Port` and optional `SNI`, `IP`, `Owner`, case-insensitive. A BOM is tolerated. Ports are validated as 1–65535. Invalid rows fail the run with the row number; there is no silent skip. No CIDR or subdomain expansion.

`evaluate`, `export`, `diff` and `version` perform **no network I/O**. Machine output goes to stdout; progress and errors go to stderr. Output is non-interactive, with color auto-detected and `NO_COLOR` honored. File output is atomic, and existing files are not overwritten without `--force`. Terminal output escapes control characters.

## Exit codes (new subcommands)
| Code | Meaning |
|---|---|
| `0` | Completed; no selected gate failure. This does not assert safety. |
| `1` | Selected policy gate failed |
| `2` | Usage, config or schema error. Matches Go `flag` behaviour. |
| `3` | Required coverage incomplete, or total probe failure |
| `4` | Internal or output error |
| `130` | Interrupted |

Precedence: 130 > 4 > 2 > 3 > 1 > 0. Partial evidence is written whenever possible.

Deferred to v0.2: CSV output for new commands, `capabilities`, `--require-complete`.

Examples use reserved `.test` names. `--help` and these docs must agree; CLI golden tests and an exit-code matrix enforce it.
