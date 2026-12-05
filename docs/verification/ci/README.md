# GitHub Actions results for `phase1/walking-skeleton`

The branch was pushed on 2026-12-04 with maintainer authorization. Only `ci.yml` ran. `external-interop.yml` is manual-dispatch only and was not run; `release.yml` runs only on `v*` tags, and none exist.

| Run | Head | Result |
|---|---|---|
| [47443204212](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47443204212) | `7759165` | **Failure, Windows test job only.** The other 7 jobs passed. |
| [47445360131](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47445360131) | `c0cc8d1` | **All 8 jobs passed**: tests on ubuntu, macos and windows (`-race` on ubuntu and macos), lint, govulncheck, bounded fuzzing, cross-build and reproducibility, containers. |
| [47450339019](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47450339019) | `ccd0314` (PR-3) | **Failure, Windows test job only**: two probe tests got `WSAECONNABORTED`, which the classifier did not know. See [../pr3/](../pr3/README.md). |
| [47450773269](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47450773269) | `b5da2a3` | **All 8 jobs passed**, with the per-OS skip report. |
| [47453053867](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47453053867) | `ea93a5a` (PR-4a) | **All 8 jobs passed.** |
| [47454402537](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47454402537) | `330de7b` (PR-4b) | **All 8 jobs passed.** On Windows, the dataset digest test passed, which shows `.gitattributes` keeps the data byte-exact under autocrlf. |
| [47488712252](https://github.com/TechnologyAnimal/Test-TlsProtocols/actions/runs/47488712252) | `d05971f` (PR-5) | **All 8 jobs passed.** |

## The Windows failure and its fixes

1. **Line endings** (`5292f75`). `core.autocrlf=true` checked the golden fixtures and the hash-pinned CycloneDX schemas out with CRLF. The byte comparisons and the SHA256SUMS check failed. Fixed with `.gitattributes` (`**/testdata/** -text`, `schema/** -text`). Reproduced and verified locally with a `core.autocrlf=true` clone: 5 failures before the fix, a pass after it.
2. **PowerShell argument splitting** (`5292f75`). The Windows default shell split `-coverprofile=coverage.out` into `-coverprofile=coverage` and `.out`; reproduced locally with `pwsh`. The test job now runs its steps with `bash` on every OS.
3. **Legacy defect D-22, through D-03** (`c0cc8d1`). 13 `pkg/scanner` unit tests timed out: the legacy scanner dials the PTR name of 127.0.0.1, and on the Windows runner that name is not `localhost`. Those tests now skip wherever PTR(127.0.0.1) is not `localhost`; legacy behaviour is unchanged.

## Skipped tests (run 47450773269)

Since `485eb42`, CI runs `go test -json` and lists every skipped test with its own message, per OS, in the log and the job summary.

| OS | Skips | Reasons |
|---|---|---|
| Linux, macOS | 1 | `TestGenerateFixtures` (runs only with `-update`) |
| Windows | 41 | the same 1; 21 legacy CLI characterization tests (goldens pinned on Linux and macOS only, by design in PR-1); **19** legacy `pkg/scanner` tests guarded for D-03/D-22 |

The D-22 skips record the runner's reverse-DNS name directly: `PTR(127.0.0.1) = ["runnervmadfh8"]`. That confirms the cause. It is 19, not the 13 that failed: the guard covers every test that uses the legacy loopback server, including 6 that passed on Windows only because they assert a failure. No `internal/evidence` or `internal/probe` test skips on any OS. The legacy skips go away when the legacy engine is removed (PR-9).

## Limits of this evidence

- The 2026-12-04 runs before `485eb42` could not show skip reasons.
- Windows runs without `-race` (a CI design choice in PR-1).
- Hosted runners float (`ubuntu-latest`, `macos-latest`, `windows-latest`), and setup-go uses `1.27.x` with `check-latest`. Later runs may use different images.
