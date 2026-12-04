# Verification strategy

Status: reconciled 2026-12-04.

## Principles
- Required tests and CI are **deterministic and offline**. Use pure-Go loopback servers (`crypto/tls` can serve TLS 1.0–1.3 and hybrid groups), synthetic PKI generated in tests or committed fixtures, pinned clocks and explicit trust roots.
- **No dependence on reverse DNS.** Existing legacy tests rely on PTR(127.0.0.1) → `localhost`; they are characterization tests only. New tests use explicit IP + SNI.
- External interoperability tests (public sites, Pester against public hosts, Docker smoke tests against public hosts) live in a **separate, manually dispatched workflow** and are never required.
- Differential tools (OpenSSL, testssl.sh, SSLyze) are optional lab aids. Differences are documented; no tool is treated as an oracle.
- Every skipped check is recorded with its reason in `docs/STATUS.md`. Nothing unexecuted is reported as passing.

## Mandatory fixture matrix (filled in by PR-3..PR-8)
| Fixture | Expected |
|---|---|
| P-256 intermediate, P-384 leaf, RSA root | CA exposure `fail` despite the leaf curve |
| P-256 root not on the wire, root in the profile | Affected path |
| P-256 leaf only; P-384/RSA CAs | Advisory; CA rule `pass` on a complete path |
| P-384 key certificate signed by a different algorithm | Key and signature not conflated |
| No Chrome-dataset path; completeness established / not established | `not_applicable` / `indeterminate` |
| Missing intermediate or missing anchor | `indeterminate`, never `pass` |
| Cross-signed affected and unaffected paths | Separate path verdicts; no predicted browser failure |
| Expired, future-dated, wrong SAN, IP SAN, malformed certificate | Specific `fail` or `indeterminate` |
| Different chains per SNI, address or profile | Distinct observations; mixed exposure |
| TLS 1.3 hybrid / classical / timeout | Group recorded / classical recorded / `inconclusive` |
| TLS 1.0 accepted; SSL 3.0 | `observed`; `unsupported_by_scanner` |
| FIPS-mode scanner vs a TLS 1.0-capable server | `unsupported_by_scanner`, never `rejected` (D-02) |
| Dual-stack PTR trap | Evidence attributed to the dialed address; no PTR use (D-03) |
| DNS failure, TCP refused, cancellation, EOF, alert | Classified; no false green |
| Duplicate certificates, repeated keys, unknown algorithm | Deduplicated assets; valid CBOM references; distinct certificate identity |
| Diff: missing target vs remediation | `removed`/`unknown` vs `resolved` |
| Bad schema, malformed CSV, hostile strings, oversized input | Bounded failure; no panic; no terminal injection |
| CI threshold, unknown coverage, interrupted run | Documented exit codes; partial output |

## Test types
- Unit, golden, integration (loopback), `-race`.
- Fuzzing of: input parsing, certificate ingestion, evidence JSON decoding and validation, the CSV loader, the CBOM exporter. Fuzz tests run as regression seeds in CI, with time- and byte-bounded fuzz runs locally or in a nightly job.
- `govulncheck`, golangci-lint (pinned), cross-platform builds, container build and local smoke test.
- Benchmarks (Phase 2) on local fixtures only. Do not fabricate results.
- Coverage target ≥ 80% for core packages. Coverage does not substitute for the mandatory fixtures.
