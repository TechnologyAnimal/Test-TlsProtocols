# PR-4a verification record

Executed locally on 2026-12-04 in the `phase1/walking-skeleton` worktree with `go version go1.27.4 darwin/arm64`. No network access: the PKI is generated in tests.

| Check | Command | Result | Log |
|---|---|---|---|
| Format, vet | `make fmt-check vet`; `GOOS=windows go vet ./internal/...` | Pass | [fmt-vet.txt](fmt-vet.txt) |
| Tests | `go test -count=1 -v ./...` | 214 passed, 0 failed, 1 skipped (`TestGenerateFixtures`) | [test.txt](test.txt) |
| Race | `go test -race -count=1 ./...` | Pass | [race.txt](race.txt) |
| Repeat | `go test -count=5 ./internal/chain` | Pass | — |
| Coverage, `internal/chain` | `go test -coverprofile` | 89.4% | [coverage.txt](coverage.txt) |
| Lint | `make lint` | 0 issues | [lint.txt](lint.txt) |
| Vulnerabilities | `make vuln` | None found | [govulncheck.txt](govulncheck.txt) |
| Cross-builds, reproducibility | `make build-all`, `make repro-check` | Pass; bit-identical | [build-all.txt](build-all.txt), [repro-check.txt](repro-check.txt) |

## Acceptance (ADR-005 validation list)

| Case | Test |
|---|---|
| P-256 intermediate under a P-384 root that is not presented: the path includes the anchor, which becomes an asset | `TestValidPathIncludesAnchorNotPresented` |
| Cross-signed intermediate: affected (P-256 root) and unaffected (P-384 root) paths reported separately | `TestCrossSignedPathsReportedSeparately` |
| Missing intermediate → `indeterminate`, never valid | `TestPathsWithoutAChainAreNotValid` |
| User-provided store; order- and duplicate-independent digest | `TestParsePEMAndDigest` |
| Expired leaf → `invalid`; hostname mismatch → `invalid`; no SNI → hostname `not_checked` | `TestPathsWithoutAChainAreNotValid` |
| One path set per profile; deterministic; input not mutated | `TestOnePathSetPerProfileAndDeterministic`, every test via `addPaths` |
| `BuilderFrom` copies without aliasing and keeps dedup and conflict rules | `TestBuilderFromCopiesAndExtends` |
| No network, host trust store or other internal package | `TestBoundaries` |

## Not executed

- CI for this commit: see [../ci/](../ci/README.md) after the push.
- The Chrome Root Store dataset: PR-4b.
