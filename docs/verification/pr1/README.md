# PR-1 verification record

Executed locally on 2026-12-04 in the `phase1/walking-skeleton` worktree with `go version go1.27.4 darwin/arm64` and `GOTOOLCHAIN` resolving to the `toolchain go1.27.4` directive. Raw logs are in this directory.

| Check | Command | Result | Log |
|---|---|---|---|
| Format, vet | `make fmt-check vet` | Pass | [fmt-vet.txt](fmt-vet.txt) |
| Unit and loopback tests | `go test -count=1 -v ./...` | Pass | [test.txt](test.txt) |
| Race detector | `go test -race -count=1 ./...` | Pass | [race.txt](race.txt) |
| Fuzzing (bounded) | `make fuzz FUZZTIME=10s` (3 targets) | Pass after D-23 handling (see below) | [fuzz.txt](fuzz.txt) |
| Static analysis | `make lint` (golangci-lint v2.15.0, `new-from-rev` 6d94d9a) | 0 issues | [lint.txt](lint.txt) |
| Vulnerabilities | `make vuln` (govulncheck v1.10.0, go1.27.4) | No vulnerabilities found | [govulncheck.txt](govulncheck.txt) |
| Cross-platform builds | `make build-all` (linux, darwin, windows × amd64, arm64) | Pass | [build-all.txt](build-all.txt) |
| Reproducible build | `make repro-check` | Bit-identical, sha256 `6d62f657…d398` | [repro-check.txt](repro-check.txt) |
| Containers | `make docker` (both images; `--network none` smoke tests; nonroot user check) | Pass | [docker.txt](docker.txt) |

## Baselines retained for comparison

- [govulncheck-baseline-6d94d9a-go1.26.1.txt](govulncheck-baseline-6d94d9a-go1.26.1.txt): the verified base, built with the go1.26.1 toolchain it previously used, has **11 reachable standard-library vulnerabilities**: 5 crypto/x509, 4 crypto/tls, 1 encoding/asn1, 1 net. Moving to go1.27.4 (ADR-010) clears all of them.
- [golangci-legacy-baseline-6d94d9a.txt](golangci-legacy-baseline-6d94d9a.txt): golangci-lint on the legacy engine reports 15 findings: 11 errcheck, 2 gosec (G306, G304), 1 nilerr, 1 SA1019. `.golangci.yml` gates on `new-from-rev` so that new code is held to the full rule set. This legacy debt is deleted together with the legacy engine and is not suppressed in place.

## Findings during verification

- **D-23 (new legacy defect, found by `FuzzParseServer`).** A port embedded in `-server` (for example `127.0.0.1:70000` or `:70000`) is not range-checked. It silently overrides `-port`, and the run reports the protocol as `false` with exit code 0. The fuzz test had assumed that `net/url` rejects ports above 65535, and that assumption was wrong. Following the PR-1 rule (pin behaviour, don't fix the legacy engine), the property was narrowed to `port >= 0`. The crashing input is kept as a seed in `cmd/test-tls-protocols/testdata/fuzz/FuzzParseServer/`, and `TestLegacyServerURLPortNotValidated` pins the behaviour.
- **PowerShell base image on arm64 hosts.** The pinned `mcr.microsoft.com/powershell:lts` digest is the multi-arch manifest list. It has linux/amd64, linux/arm/v7 and windows/amd64 entries but **no linux/arm64**, so on an Apple-silicon host Docker selects arm/v7 and emits `InvalidBaseImagePlatform`. The smoke test still passed. CI (ubuntu, amd64) gets the amd64 image. This affects local runs only and is not a defect in the pin.

## Not executed (not represented as passing)

- **GitHub Actions** (`ci.yml`, `release.yml`, `external-interop.yml`): the branch has not been pushed, by instruction, so no workflow has run. Windows and Linux test-matrix results therefore exist only as workflow definitions. Locally, only darwin/arm64 tests were executed. Windows and Linux binaries were cross-compiled but not run.
- **Windows characterization tests**: `runCLI` skips on Windows because the goldens depend on platform verifier wording. The skip itself is untested until CI runs.
- **External interoperability** (`-tags=integration` Go tests, Pester): manual-dispatch only, and they contact public hosts. Not run.
- **Release workflow / GoReleaser**: not run. Release hardening is PR-10.
