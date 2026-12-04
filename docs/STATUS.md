# Project status and working record

**Read this first** when resuming work (people and agents). It is the durable record of decisions, completed work, open issues and verification results. Update it at each milestone and before context compaction. Conversation history is not a source of truth.

| | |
|---|---|
| Phase | 1 — walking skeleton (authorized 2026-12-04 for doc reconciliation, PR-1, PR-2) |
| Development branch | `phase1/walking-skeleton` (local only; **not pushed**) |
| Verified base | `6d94d9a55b78c138e43cba2c53bb7c9e17365322` (`feat/go-scanner-fips-ci`) |
| Default branch | `master` @ `acf58e8` — untouched |
| Working name | `test-tls-protocols` (provisional; product naming deferred) |

## Standing constraints (from maintainer)

- Do not merge into the default branch, create releases or tags, push to the remote, or publish assessment materials without explicit maintainer authorization.
- Do not scan third-party infrastructure. Required tests and CI use loopback fixtures only. Authorized external interoperability tests stay optional and separate.
- Keep each PR independently reviewable, with no unrelated refactoring. Do not report a check as passing unless it was executed.
- No FIPS-compliance claims. Keep scanner operating mode, module validation, observed remote algorithms and remote compliance separate.
- Never claim that Chrome will definitively accept or reject an endpoint.

## Approved decisions (Phase 0 review, 2026-12-04)

| ID | Decision | ADR |
|---|---|---|
| D1 | Replace the scanner engine; preserve repository, history, Apache-2.0 and useful functionality | [ADR-001](adr/0001-replace-engine-preserve-repository.md) |
| D2 | Replace boolean results with explicit observation states; keep legacy flags through adapters, not incorrect semantics | [ADR-008](adr/0008-license-and-cli-compatibility.md) |
| D3 | Go 1.27 minimum supported release series; build with the latest security-patched stable release | [ADR-010](adr/0010-go-toolchain-baseline.md) |
| D4 | Official `cyclonedx-go`, pinned; CycloneDX 1.7 is an MVP requirement | [ADR-003](adr/0003-native-evidence-and-cyclonedx-projection.md) |
| D5 | Embed a versioned Chrome Root Store **reference dataset** (not a verifier) with provenance and a reproducible update path | [ADR-005](adr/0005-trust-profiles-and-chrome-reference-dataset.md) |

Open maintainer actions:
- **Enable GitHub private vulnerability reporting.** It is currently disabled, but SECURITY.md points to it.
- Decide product naming (deferred).
- Decide the v0.1 target date (recommendation: release candidate before mid-February 2027).
- Decide PowerShell module policy (recommendation: maintenance freeze).

## Work log

| Date | Milestone | Result |
|---|---|---|
| 2026-12-04 | Phase 0 assessment | Conditional GO. See [phase0/ASSESSMENT.md](phase0/ASSESSMENT.md); evidence in [phase0/evidence/](phase0/evidence/). |
| 2026-12-04 | Independent review approval | D1–D5 approved; refinements recorded in [phase0/INDEPENDENT-REVIEW.md](phase0/INDEPENDENT-REVIEW.md). |
| 2026-12-04 | Docs reconciliation | Done (commit `docs:` on `phase1/walking-skeleton`). Package docs moved under `docs/`; ADRs split into 001–012; FIPS.md, README and SECURITY.md factual corrections. `CONTRIBUTING.md` references `make check`, which arrives in PR-1. |
| 2026-12-04 | PR-1 (CI, tooling, characterization tests) | Done locally, not pushed. All local checks pass; see [verification/pr1/](verification/pr1/README.md). Fuzzing found D-23. Legacy lint debt (15) gated by `new-from-rev`; the base had 11 reachable stdlib vulns on go1.26.1, 0 on go1.27.4. |
| — | PR-2 (native evidence model) | Pending |

## Verified facts to reuse (with dates)

- Latest stable Go is **go1.27.4** (2026-11-10), with security fixes to cgo, the go command, compiler, linker and net/http. go1.27.2 and go1.27.3 carried crypto/tls and crypto/x509 security fixes. **go1.27.5 is not released.**
- The go.dev FIPS page says Go Cryptographic Module v1.26.0 (CMVP #5581) "is available from Go 1.26.12, Go 1.27.5". **No stable release contains it yet.** Module v1.0.0 (CMVP #5247) is selectable with `GOFIPS140=v1.0.0`.
- CycloneDX spec tag 1.7.2 (`349314a9`, 2026-09-17); `cyclonedx-go` v0.12.0. PKIC CBOM profiles target CycloneDX **2.0-dev** (ratification expected December 2026) and treat 1.6/1.7 as legacy.
- Chrome Root Store at Chromium `e984fd0e`, textproto v45 (last changed `772326f1`, 2026-11-05): 95 anchors, 3 of them P-256. The March 15, 2027 rule is **not** encoded there.

## Open defects (legacy engine, tracked until replaced)

D-01..D-22 in [phase0/ASSESSMENT.md §5](phase0/ASSESSMENT.md#5-confirmed-defects). None is fixed in PR-1 or PR-2 by design. PR-1 pins current behaviour with characterization tests; the engine replacement fixes the defects.

- **D-23** (found 2026-12-04 by `FuzzParseServer` in PR-1): a port embedded in `-server` is not range-checked (for example `127.0.0.1:70000`). It overrides `-port`, and the run reports `false` with exit 0. Pinned by `TestLegacyServerURLPortNotValidated`. Same class as D-14.

## Checks that could not be executed

Recorded per milestone below. Never represent these as passing.

- PR-1: GitHub Actions have not run (branch not pushed). Tests were executed on darwin/arm64 only; Linux and Windows binaries were cross-compiled but not run. Windows characterization tests skip by design. External interop (Go integration, Pester) and the release workflow were not run. Details: [verification/pr1/](verification/pr1/README.md).
- Phase 0: govulncheck was blocked by the session permission policy; the local staticcheck is too old for Go 1.27; Docker builds were impossible because the daemon was down; integration, Pester and Docker smoke tests were skipped because they contact external hosts.
