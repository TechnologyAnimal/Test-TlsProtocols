# Ordered implementation backlog

IDs are local planning labels, not GitHub issues. S < 300 LOC, M 300–800, L > 800 (including tests). Each PR follows AGENTS.md: report the base SHA, scope, files, exact commands and results, and risks. Required tests use no network.

| ID | Status | Work | Depends | Size | Acceptance evidence |
|---|---|---|---|---|---|
| P0-01 | Done | Baseline audit, pinned SHA, standards validation | — | — | [phase0/ASSESSMENT.md](phase0/ASSESSMENT.md) |
| P0-02 | Done | Docs reconciliation, ADRs, review refinements | P0-01 | — | This docs tree; [phase0/INDEPENDENT-REVIEW.md](phase0/INDEPENDENT-REVIEW.md) |
| PR-1 | Done (7647625; Windows CI fixes 5292f75, c0cc8d1); CI green; not merged | CI on all branches and PRs, least privilege, SHA-pinned actions, Go 1.27 latest patch, race, govulncheck, golangci-lint v2, pinned tools module, external tests split into a manual workflow, characterization tests of legacy CLI, fuzz targets for input parsing, container build and local smoke test | P0 | S–M | CI green without outbound scanning; goldens committed |
| PR-2 | Done (ab51ec4, 93eaa71); CI green; not merged | `internal/evidence`: types, states, IDs, canonical JSON, digest, validation, JSON Schema, fixtures, fuzzing, CycloneDX 1.7 proof (test-only) | PR-1 | L | Round-trip, determinism, invariants, schema sync, CBOM schema and semantic checks |
| PR-3 | Done locally (authorized 2026-12-04); see verification/pr3 | `internal/probe`: resolution observations, pinned dial + SNI, one handshake per profile, conservative error adapter, worker pool, budgets, truncation | PR-2 | L | Loopback matrix incl. PTR trap (D-03), FIPS-mode `unsupported_by_scanner` (D-02), connection count (D-05), cancellation without leaks |
| PR-4 | Done (4a, 4b) | `internal/chain` (certificate facts already in `evidence.CertificateAssets`): path construction under trust profiles, embedded Chrome RS dataset + update script + NOTICE, user stores | PR-2 | M | P-256 intermediate/root, cross-sign, missing intermediate → indeterminate |
| PR-5 | Planned | `internal/policy`: 9 rules (the original 7 plus TLS13-SUPPORT-001 and IR8547-ALG-001, added 2026-12-04), pure evaluation, lifecycle | PR-2, PR-4 | M | Per-rule outcome fixtures; zero false-pass negative set |
| PR-6 | Planned | CLI `scan` / `evaluate` / `version`, rendering, sanitization, atomic writes, exit codes | PR-3, PR-5 | M | CLI goldens, exit-code matrix, network-disabled `evaluate` |
| PR-7 | Planned | `internal/cbom` exporter (promotes the PR-2 proof) | PR-2, PR-4 | M | Schema + semantic + determinism tests |
| PR-8 | Planned | `diff` | PR-5 | S–M | Removed-vs-resolved, policy-version change |
| PR-9 | Planned | Legacy adapter on the new engine; remove the old engine; migration notes | PR-3, PR-6 | M | PR-1 goldens change only for documented D-xx |
| PR-10 | Planned | Release hardening: version info, SBOM, signing, provenance, distroless non-root image; ship `NOTICE` and the Chromium `LICENSE` in release archives and the image (BSD-3 binary redistribution) | PR-6..9 | M | Local dry-run artifacts verified |

Phase 2+ is listed in [ROADMAP.md](ROADMAP.md). Candidates recorded since:
- Per-version cipher-suite enumeration profiles. Suites Go cannot offer are `unsupported_by_scanner`.
- An SP 800-52r2 (and later r3) cipher-suite policy pack, sourced from NIST. Results are framed as "recommended by", never "compliant".
