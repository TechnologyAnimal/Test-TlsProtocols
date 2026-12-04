# Repository baseline review checklist

Prior conversation identified potential issues below. Current branch could not be fetched in this turn, so these are unverified hypotheses, not confirmed findings. Verify against pinned local SHA and record file/line, reproduction, severity, fix and regression tests. Reject stale claims explicitly.

| Area | Check |
|---|---|
| Chain | Only leaf captured? Full peer chain and root provenance missing? |
| Public key | Signature algorithm confused with subject key or curve? |
| FIPS | Boolean or suite allowlist claims remote compliance? No observation passes gate? |
| Handshake | First successful protocol only? Second handshake yields inconsistent evidence? |
| Network | Resolves IP but dials hostname again? SNI conflated with IP? |
| Errors | Timeouts/unsupported engine treated as server rejects? |
| Coverage | SSL3 or complete cipher enumeration advertised without capability? |
| Fingerprints | SHA-1 only? SHA-256 DER and SPKI needed? |
| Batch | Sequential targets or unbounded goroutines? Cancellation/FD limits? |
| Output | Stable machine formats, malformed input, exit codes and legacy flags? |
| CI | Pinned actions, least privilege, branch/release boundaries, actual cross-platform tests? |

Inspect README, go.mod, scanner package, command, tests, FIPS docs, Docker and all CI. Compare master and relevant feature branches. Capture baseline commands and logs. Establish performance fixture, no public scan in baseline. Audit dependency licenses and Go toolchain support. Inventory external APIs/CLI users before breaking changes. Confirm Apache license in actual branch.

---

## Outcome (Phase 0, 2026-12-04, base `6d94d9a`)
Full results with file and line references and reproductions are in [../phase0/ASSESSMENT.md §5](../phase0/ASSESSMENT.md#5-confirmed-defects).

| Area | Result |
|---|---|
| Chain | **Confirmed:** leaf only, no chain, no key facts (D-09) |
| Public key | **Partly rejected:** the signature algorithm is labelled correctly; key facts are absent (D-09) |
| FIPS | **Confirmed:** suite-only "FIPSCompliant" (D-17); the gate passes with no evidence (D-01); FIPS-mode false negative (D-02); SHA-1 panic in `fips140=only` (D-10) |
| Handshake | **Confirmed:** hidden extra handshake using the lowest successful version (D-05) |
| Network | **Confirmed:** PTR name used to dial and as SNI (D-03); joined address string; re-dial by name (D-04) |
| Errors | **Confirmed:** every failure collapses to `false` (D-06, D-07) |
| Coverage | **Confirmed:** SSL 3.0 advertised (D-08). **Rejected:** full cipher enumeration is not claimed |
| Fingerprints | **Confirmed:** SHA-1 only (D-09) |
| Batch | **Rejected:** goroutines are not unbounded. **Confirmed:** sequential targets with no cancellation (D-16) |
| Output | **Confirmed:** JSON shape depends on result count (D-12); exit-code collision (D-11); terminal injection (D-13). **Rejected:** IPv6 parsing works |
| CI | **Confirmed:** never ran; public hosts in CI; tag-pinned actions; no permissions block; v1 golangci config (D-20) |
