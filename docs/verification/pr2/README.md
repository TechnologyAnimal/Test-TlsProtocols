# PR-2 verification record

Executed locally on 2026-12-04 in the `phase1/walking-skeleton` worktree with `go version go1.27.4 darwin/arm64`. Raw logs are in this directory.

| Check | Command | Result | Log |
|---|---|---|---|
| Format, vet | `make fmt-check vet` | Pass | [fmt-vet.txt](fmt-vet.txt) |
| Tests (all packages) | `go test -count=1 -v ./...` | 172 passed (tests and subtests), 0 failed, 1 skipped (`TestGenerateFixtures`, runs only with `-update`) | [test.txt](test.txt) |
| Race detector | `go test -race -count=1 ./...` | Pass | [race.txt](race.txt) |
| Coverage, `internal/evidence` | `go test -coverprofile` | 80.5% of statements | [coverage.txt](coverage.txt) |
| Fuzzing (bounded) | `make fuzz FUZZTIME=10s`: 6 targets, 3 legacy and 3 new (`FuzzDecodeEvidence`, `FuzzDecodeAssessment`, `FuzzIDInjective`) | Pass, no new crashers | [fuzz.txt](fuzz.txt) |
| Static analysis | `make lint` (gated `new-from-rev`); also run **without** the gate on `./internal/...` | 0 issues in both | [lint.txt](lint.txt) |
| Vulnerabilities | `make vuln` (govulncheck v1.10.0) | No vulnerabilities found | [govulncheck.txt](govulncheck.txt) |
| Cross-platform builds | `make build-all` | Pass (6 targets) | [build-all.txt](build-all.txt) |
| Reproducible build | `make repro-check` | Bit-identical | [repro-check.txt](repro-check.txt) |
| Binary dependencies | `go version -m dist/test-tls-protocols-linux-amd64` | Only the main module: no third-party code linked | (command output recorded in STATUS) |
| Containers | `make docker` (Dockerfile-go now copies `go.sum` and `internal/`) | Pass; same local-only arm/v7 PowerShell base warning as PR-1 | [docker.txt](docker.txt) |

## Evidence-model proof points (all in `go test ./internal/evidence`)

| Requirement | Test |
|---|---|
| Fixtures valid, canonical, byte-stable round trip | `TestFixturesRoundTrip` |
| Every observation state and policy outcome exercised | `TestFixtureCoverage` |
| Determinism under reordering and time zones; order-significant lists untouched | `TestDeterminism` |
| Idempotent add, conflict on differing duplicates, input normalization | `TestBuilderDedupAndConflict`, `TestNormalizeTargetName` |
| One mutation per invariant → expected error code (33 cases) | `TestValidateRejectsInvariantViolations` |
| Missing evidence never becomes a pass (every non-positive state, empty refs, mixed refs, no-evidence mode) | `TestNoPassWithoutEvidence` |
| Assessment invariants (digest, IDs, reasons, findings, dates) | `TestValidateAssessmentRejects` |
| Unknown major rejected; newer minor with unknown fields and enums tolerated as warnings; trailing data; size limit | `TestCompatibility` |
| Canonical algorithm vocabulary, hybrid identity, unknown-group handling | `TestAlgorithmVocabulary` |
| Import boundary (no `crypto/tls`, `net`, `os`, CycloneDX or internal imports); local IANA tables equal `crypto/tls` names | `TestImportBoundary`, `TestIANATablesMatchCryptoTLS` |
| ID golden values, length delimiting, domain separation, per-run vs stable IDs | `TestIDGolden`, `TestIDLengthDelimitedAndDomainSeparated`, `FuzzIDInjective` |
| JSON Schema validates fixtures; rejects 7 structural negatives; tolerates unknown fields | `TestFixturesMatchJSONSchema` |
| Schema ↔ Go types sync (properties, required, enums, date-time, `$ref`s); drift injection detected | `TestSchemaInSyncWithTypes` (manually checked by injecting 3 drifts) |
| CycloneDX 1.7: pinned schemas hash-verified, schema-valid, semantic checks, registry identifiers, hybrid, determinism, golden, 6 negative controls | `TestCycloneDX17Proof` |

## Defects found and fixed during PR-2 (in new code)

- `canonicalAddr` accepted IPv4-mapped IPv6 (`::ffff:192.0.2.20` round-trips unchanged through `netip`), so the validator disagreed with the builder, which unmaps. The mutation test caught it, and it was fixed by rejecting `Is4In6`.

## Not executed (not represented as passing)

- ~~GitHub Actions; Linux and Windows test execution.~~ Superseded on 2026-12-04: CI ran green on ubuntu, macos and windows, including this package's tests and fuzz targets, after a Windows line-ending fix. See [verification/ci/](../ci/README.md).
- `cyclonedx-cli` differential validation and CBOMkit import (optional per cyclonedx.md; tools not installed, and not attempted).
- External interoperability tests (manual workflow only).

## Follow-up commit within PR-2

The first PR-2 commit imported `crypto/tls` into `internal/evidence` for version and cipher-suite names. That violated the ARCHITECTURE.md boundary. The follow-up commit replaces it with local IANA tables, which are cross-checked against `crypto/tls` in tests, and adds `TestImportBoundary`. It also documents that per-certificate facts live in `internal/evidence`. Logs in this directory (test, race, lint, coverage, repro) were refreshed after the follow-up. The fuzz, vuln, build-all and docker logs are from the first commit. The follow-up changed only name tables, tests and docs.
