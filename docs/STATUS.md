# Project status and working record

**Read this first** when resuming work (people and agents). It is the durable record of decisions, completed work, open issues and verification results. Update it at each milestone and before context compaction. Conversation history is not a source of truth.

| | |
|---|---|
| Phase | 1 — walking skeleton (authorized 2026-12-04 for doc reconciliation, PR-1, PR-2; PR-3 authorized later the same day) |
| Development branch | `phase1/walking-skeleton` (pushed to `origin` 2026-12-04 with maintainer authorization; no PR, not merged) |
| Verified base | `6d94d9a55b78c138e43cba2c53bb7c9e17365322` (`feat/go-scanner-fips-ci`) |
| Default branch | `master` @ `acf58e8` — untouched |
| Working name | `test-tls-protocols` (provisional; product naming deferred) |

## Standing constraints (from maintainer)

- **Never merge into `master`.** Tags and releases also need explicit maintainer authorization.
- **Delegation (2026-12-04):** the maintainer put Claude in charge of the development branch and of engineering decisions ("take charge of a branch, and decision making, but don't merge into main"). Claude pushes, opens draft PRs and starts backlog items without asking. It records each decision in the decision log below. Decisions that need a trademark or licence review (product name, licence) stay with the maintainer.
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
- ~~Enable GitHub private vulnerability reporting.~~ Done 2026-12-04 (default settings; API reports `{"enabled":true}`). Resolves D-21.
- Decide product naming (deferred). Before the first release, also decide whether the `ttp` prefixes stay: the CBOM property namespace `ttp:` and the evidence ID domain tag `ttp-evidence-id/v1`. Changing the tag changes every ID and is a major schema version.
- Decide the v0.1 target date (recommendation: release candidate before mid-February 2027).
- Decide PowerShell module policy (recommendation: maintenance freeze).

## Decision log (delegated; newest last)

| Date | Decision | Why |
|---|---|---|
| 2026-12-04 | Open stacked **draft** PRs for review: PR-1 (base `feat/go-scanner-fips-ci`), PR-2 (base PR-1), PR-3 plus follow-ups (base PR-2). History is not rewritten, so the CI fixes for PR-1 appear in the PR-3 stack and are called out there. | Reviewable units without force-pushing. `master` lacks the Go engine commit `6d94d9a`, so PRs against it would show unrelated code. |
| 2026-12-04 | The evidence ID domain tag `ttp-evidence-id/v1` is **frozen** as an opaque internal constant, whatever the product is called. Only the user-visible CBOM property prefix `ttp:` follows the eventual name. | Removes the product name from the critical path. IDs never display the tag, and changing it later would change every ID. |
| 2026-12-04 | Product naming stays with the maintainer (trademark review, PRODUCT.md). Claude's candidate check is recorded in the conversation summary below. | Legal review cannot be delegated to code work. |
| 2026-12-04 | Research KeyCensus and CipherFlag for COMPETITIVE.md. No MVP scope change. | Keep the competitive picture current without chasing features. |
| 2026-12-04 | Start PR-4 (`internal/chain`). | Next item in the backlog; PR-3 complete with CI green. |
| 2026-12-04 | Split PR-4: **PR-4a** = path construction and user-provided profiles, with `evidence.BuilderFrom`; **PR-4b** = the embedded Chrome Root Store dataset, update script and NOTICE. | Keeps each change reviewable; the dataset brings third-party data and licensing. |
| 2026-12-04 | No `system` trust profile in v0.1. | Go cannot enumerate the system pool, so a system profile could have no anchor count, digest or provenance (ADR-005 requires them). |
| 2026-12-04 | The maintainer's private 2022 repo `TechnologyAnimal/CipherChecker` (PowerShell, no licence): no code imported. Two Phase 2 candidates recorded: per-version cipher-suite enumeration, and an SP 800-52r2 suite policy pack sourced from NIST. | Different language, unlicensed and private. Its "FedRAMP compliant" framing conflicts with the no-compliance-claims rule. Go's client cannot offer most SP 800-52r2 suites (CCM, DHE, static DH, DSS), so enumeration would report many as `unsupported_by_scanner`. |
| 2026-12-04 | Chrome TLS anchors = `trust_anchors` plus the `additional_certs` marked `tls_trust_anchor` (110 at v45). The 144 EUTL-only additional certs are excluded. | The dataset itself says those 15 are TLS trust anchors. Leaving them out would mark leaf-plus-root chains through, for example, GTS WE1 as indeterminate when Chrome's data trusts them. It also finds 5 more P-256 anchors relevant to CHROME-P256-CA-001. |
| 2026-12-04 | Embed only the PEM blocks of the upstream `.certs` files, with upstream and embedded digests in `provenance.json`; keep the textproto verbatim. Read it with a small strict reader, not a protobuf dependency. | Halves the embedded size and stays reviewable against upstream. No new module dependency. Strictness turns upstream schema changes into test failures. |
| 2026-12-04 | Add a root `NOTICE` for the Chromium BSD-3 dataset. Shipping it with release archives is a backlog item for the release PR. | BSD-3 binary redistribution needs the notice; the licence choice for the project itself stays with the maintainer. |
| 2026-12-04 | PR-5 subjects: (target, endpoint) plus the leaf, the profile, or for CHROME-P256-CA-001 the path's CA certificates (not the leaf or dataset version). | Findings must be trackable across runs (result and finding IDs derive from subjects). Excluding the leaf and dataset version keeps a P-256 exposure finding stable across renewals and dataset updates. |
| 2026-12-04 | Indeterminate findings keep the rule's severity. CERT-EXPIRY-001 warns through a `fail` with severity `low` (`expires_within_window`); there is no "warn" outcome. | No false green: an unknown must be able to trip a gate. The five outcomes are fixed by ADR-012. |
| 2026-12-04 | IR8547 key establishment fails if any observed handshake (including a pinned TLS 1.2 profile) was classical. PQC-KEX-001 passes if any handshake was post-quantum. | IR 8547 is about what the endpoint will negotiate; PQC-KEX-001 is about whether post-quantum key establishment is available. Both rationales name the profiles. |
| 2026-12-04 | OMB and IR 8547 findings become `effective` on their dates; Chrome's stays `announced`. | Those dates are fixed in published documents; Chrome's is an announced intent. |

Naming check (2026-12-04): GitHub has `0x00nier/CipherSurvey` (dormant 2021 notebook), `ananyapillai01/CipherGauge` (password-security analyzer, created 2026-11-30: avoid), `NetSecEngineer/cipherstrata-comments` (2026-04); nothing found for CipherCarto. No trademark or domain check was done.

## Work log

| Date | Milestone | Result |
|---|---|---|
| 2026-12-04 | Phase 0 assessment | Conditional GO. See [phase0/ASSESSMENT.md](phase0/ASSESSMENT.md); evidence in [phase0/evidence/](phase0/evidence/). |
| 2026-12-04 | Independent review approval | D1–D5 approved; refinements recorded in [phase0/INDEPENDENT-REVIEW.md](phase0/INDEPENDENT-REVIEW.md). |
| 2026-12-04 | Docs reconciliation | Done (commit `docs:` on `phase1/walking-skeleton`). Package docs moved under `docs/`; ADRs split into 001–012; FIPS.md, README and SECURITY.md factual corrections. `CONTRIBUTING.md` references `make check`, which arrives in PR-1. |
| 2026-12-04 | PR-1 (CI, tooling, characterization tests) | Done locally, not pushed. All local checks pass; see [verification/pr1/](verification/pr1/README.md). Fuzzing found D-23. Legacy lint debt (15) gated by `new-from-rev`; the base had 11 reachable stdlib vulns on go1.26.1, 0 on go1.27.4. |
| 2026-12-04 | PR-2 (native evidence model) | Done locally, not pushed. `internal/evidence`, `schema/v1`, fixtures, CycloneDX 1.7 proof. All local checks pass; see [verification/pr2/](verification/pr2/README.md). Test-only deps pinned: cyclonedx-go v0.12.0, jsonschema/v6 v6.0.2. |
| 2026-12-04 | Push and CI | Branch pushed with authorization. CI green after Windows fixes; see [verification/ci/](verification/ci/README.md). |
| 2026-12-04 | Maintainer decisions | Add TLS13-SUPPORT-001 and IR8547-ALG-001 to PR-5 ([policy.md](specifications/policy.md)). PR-3 authorized. Product name still undecided. |
| 2026-12-04 | Delegation | Claude in charge of the branch and engineering decisions; no merge into `master`. See the decision log. |
| 2026-12-04 | PR-3 (`internal/probe`) | Done. Loopback-only tests; all local checks pass; see [verification/pr3/](verification/pr3/README.md). The new engine addresses D-02, D-03, D-05, D-14 and D-23; the legacy engine still has them until PR-9. Not wired into the CLI yet (PR-6). |
| 2026-12-04 | PR-4a (`internal/chain`) | Done. Trust paths per observation and profile with crypto/x509; user-provided profiles; missing intermediate → `indeterminate`. See [verification/pr4/](verification/pr4/README.md). |
| 2026-12-04 | PR-4b (Chrome Root Store dataset) | Done. Embedded v45 at `e984fd0e` with provenance, update script and NOTICE; 110 TLS anchors. See [verification/pr4b/](verification/pr4b/README.md). |
| 2026-12-04 | PR-5 (`internal/policy`) | Done. 9 typed rules, pure evaluation, assessments validated against the evidence; zero false-pass negative set. See [verification/pr5/](verification/pr5/README.md). |
| next | PR-6 (CLI `scan` / `evaluate` / `version`) | Next. |

## Verified facts to reuse (with dates)

- Latest stable Go is **go1.27.4** (2026-11-10), with security fixes to cgo, the go command, compiler, linker and net/http. go1.27.2 and go1.27.3 carried crypto/tls and crypto/x509 security fixes. **go1.27.5 is not released.**
- The go.dev FIPS page says Go Cryptographic Module v1.26.0 (CMVP #5581) "is available from Go 1.26.12, Go 1.27.5". **No stable release contains it yet.** Module v1.0.0 (CMVP #5247) is selectable with `GOFIPS140=v1.0.0`.
- CycloneDX spec tag 1.7.2 (`349314a9`, 2026-09-17); `cyclonedx-go` v0.12.0. PKIC CBOM profiles target CycloneDX **2.0-dev** (ratification expected December 2026) and treat 1.6/1.7 as legacy.
- Chrome Root Store at Chromium `e984fd0e`, textproto v45 (last changed `772326f1`, 2026-11-05): 95 `trust_anchors` (3 P-256) plus 15 trusted intermediates marked `tls_trust_anchor` (5 P-256: GTS WE1–WE4, AE1), so **110 TLS anchors, 8 P-256** (corrected 2026-12-04, PR-4b). The March 15, 2027 rule is **not** encoded there.

## Evidence contract quick reference (PR-2)

- Spec: [specifications/evidence-model.md](specifications/evidence-model.md). Schema: `schema/v1/`. Code: `internal/evidence`.
- States: observed, rejected, inconclusive, unreachable, unsupported_by_scanner, not_attempted. Outcomes: pass, fail, indeterminate, not_applicable, not_evaluated.
- IDs: `run:`, `tgt:`, `ep:`, `obs:`, `cert:sha256:` (full DER), `key:sha256:` (SPKI), `alg:`, `tp:`, `path:`, `res:`, `fnd:`. Derivation pinned by golden tests.
- Regenerating fixtures changes certificate bytes (non-reproducible keygen). Regenerate only deliberately, then re-run the CBOM golden update.

## Open defects (legacy engine, tracked until replaced)

D-01..D-22 in [phase0/ASSESSMENT.md §5](phase0/ASSESSMENT.md#5-confirmed-defects). None is fixed in PR-1 or PR-2 by design. PR-1 pins current behaviour with characterization tests; the engine replacement fixes the defects.

- **D-22 observed in CI** (2026-12-04): on GitHub `windows-latest`, 13 legacy `pkg/scanner` unit tests failed because PTR(127.0.0.1) is not `localhost` there and the legacy scanner dials the PTR name (D-03). They now skip where PTR(127.0.0.1) ≠ `localhost`, with the observed name in the skip message; they still run on Linux and macOS.
- **D-23** (found 2026-12-04 by `FuzzParseServer` in PR-1): a port embedded in `-server` is not range-checked (for example `127.0.0.1:70000`). It overrides `-port`, and the run reports `false` with exit 0. Pinned by `TestLegacyServerURLPortNotValidated`. Same class as D-14.

## Known risks and open items (from PR-2)

- PKIC CBOM profiles target CycloneDX 2.0-dev (ratification expected December 2026). The 1.7 conventions in cyclonedx.md may need a 2.0 projection; versions are never relabelled.
- The `ttp:` property namespace and the ID domain tag `ttp-evidence-id/v1` are tied to the working name. Renaming the namespace changes CBOM output only; renaming the tag changes every evidence ID (major version). Decide before the first release.
- US federal reporting: no mandated inventory or CBOM format exists; CISA's CBOM minimum elements are due about 2027-03-19 (EO 14412 §5(d), computed). FedRAMP CR26 has no PQC rules. See [research/US-FEDERAL-PQC.md](research/US-FEDERAL-PQC.md).
- `Validate` parses certificate DER with `crypto/x509`. Each certificate is bounded at 64 KiB, and the document at the caller's limit (default 64 MiB). PR-6 should set a lower CLI default.
- `subject` and `issuer` strings come from Go's `pkix.Name.String()` and may change across Go releases. They are display facts, not identity, and are not cross-checked against the DER.
- The CBOM projection shows an anchor that was not presented as a standalone certificate component (see cyclonedx.md). PR-7 decides how to mark it.

## Checks that could not be executed

Recorded per milestone below. Never represent these as passing.

- PR-3: container build not rerun locally (CI builds both images). See [verification/pr3/](verification/pr3/README.md).
- CI: green on 2026-12-04 through PR-4b (run 47454402537, `330de7b`, ubuntu/macos/windows), with skipped tests listed per OS; see [verification/ci/](verification/ci/README.md). Not run: `external-interop.yml` (manual) and `release.yml` (tags only).
- PR-2: `cyclonedx-cli` differential validation and CBOMkit import were not run. Details: [verification/pr2/](verification/pr2/README.md).
- PR-1: Windows characterization tests skip by design. External interop (Go integration, Pester) and the release workflow were not run. Details: [verification/pr1/](verification/pr1/README.md).
- Phase 0: govulncheck was blocked by the session permission policy; the local staticcheck is too old for Go 1.27; Docker builds were impossible because the daemon was down; integration, Pester and Docker smoke tests were skipped because they contact external hosts.
