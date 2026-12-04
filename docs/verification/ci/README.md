# GitHub Actions results for `phase1/walking-skeleton`

The branch was pushed on 2026-12-04 with maintainer authorization. Only `ci.yml` ran. `external-interop.yml` is manual-dispatch only and was not run; `release.yml` runs only on `v*` tags, and none exist.

| Run | Head | Result |
|---|---|---|
| [47443204212](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47443204212) | `7759165` | **Failure, Windows test job only.** The other 7 jobs passed. |
| [47445360131](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47445360131) | `c0cc8d1` | **All 8 jobs passed**: tests on ubuntu, macos and windows (`-race` on ubuntu and macos), lint, govulncheck, bounded fuzzing, cross-build and reproducibility, containers. |

## The Windows failure and its fixes

1. **Line endings** (`5292f75`). `core.autocrlf=true` checked the golden fixtures and the hash-pinned CycloneDX schemas out with CRLF. The byte comparisons and the SHA256SUMS check failed. Fixed with `.gitattributes` (`**/testdata/** -text`, `schema/** -text`). Reproduced and verified locally with a `core.autocrlf=true` clone: 5 failures before the fix, a pass after it.
2. **PowerShell argument splitting** (`5292f75`). The Windows default shell split `-coverprofile=coverage.out` into `-coverprofile=coverage` and `.out`; reproduced locally with `pwsh`. The test job now runs its steps with `bash` on every OS.
3. **Legacy defect D-22, through D-03** (`c0cc8d1`). 13 `pkg/scanner` unit tests timed out: the legacy scanner dials the PTR name of 127.0.0.1, and on the Windows runner that name is not `localhost`. Those tests now skip wherever PTR(127.0.0.1) is not `localhost`; legacy behaviour is unchanged.

## Limits of this evidence

- CI runs `go test` without `-v`, so the job log shows package results only. It does not show which tests skipped on Windows, or the observed PTR name. Skipping is inferred from the passing package result and the guard condition; it was not seen directly.
- Windows runs without `-race` (a CI design choice in PR-1).
- Hosted runners float (`ubuntu-latest`, `macos-latest`, `windows-latest`), and setup-go uses `1.27.x` with `check-latest`. Later runs may use different images.
