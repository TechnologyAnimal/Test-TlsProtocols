# PR-3 verification record

Executed locally on 2026-12-04 in the `phase1/walking-skeleton` worktree with `go version go1.27.4 darwin/arm64`. All TLS tests use loopback listeners, a fake resolver or a fake dialer. No other host is contacted.

| Check | Command | Result | Log |
|---|---|---|---|
| Format, vet | `make fmt-check vet`; also `GOOS=windows` and `GOOS=linux go vet ./internal/probe` | Pass | [fmt-vet.txt](fmt-vet.txt) |
| Tests (all packages) | `go test -count=1 -v ./...` | 202 passed, 0 failed, 1 skipped (`TestGenerateFixtures`, `-update` only) | [test.txt](test.txt) |
| Race detector | `go test -race -count=1 ./...`; also `-race -count=3 ./internal/probe` | Pass | [race.txt](race.txt) |
| Flakiness | `go test -count=20 ./internal/probe` | 600 passed | — |
| Coverage, `internal/probe` | `go test -coverprofile` | 92.3% of statements | [coverage.txt](coverage.txt) |
| Fuzzing | `make fuzz FUZZTIME=30s`: 7 targets, including the new `FuzzParseTarget` | Pass, no crashers | [fuzz.txt](fuzz.txt) |
| Static analysis | `make lint` | 0 issues | [lint.txt](lint.txt) |
| Vulnerabilities | `make vuln` | No vulnerabilities found | [govulncheck.txt](govulncheck.txt) |
| Cross-builds, reproducibility | `make build-all`, `make repro-check` | Pass; bit-identical | [build-all.txt](build-all.txt), [repro-check.txt](repro-check.txt) |

## Acceptance criteria (from the PR-3 recommendation)

| Criterion | Test |
|---|---|
| Every observation state produced by the probe | `observed`, `rejected`: `TestRejectionIsSpecificToTheOffer`; `inconclusive`, `unreachable`: `TestUnreachableAndInconclusive`, `TestResolution`; `unsupported_by_scanner`: `TestOneConnectionPerAttempt`, `TestFIPSModeExcludesLegacyVersionsWithoutConnecting`; `not_attempted`: `TestTargetBudget`, `TestCancellationWithoutLeaks` |
| No reverse-DNS steering (D-03) | `TestNoReverseDNSAndExplicitSNI` (a resolver that fails the test if called; the server records the SNI); `TestBoundaries` (no `LookupAddr` in source) |
| FIPS mode → `unsupported_by_scanner` (D-02) | `TestFIPSModeExcludesLegacyVersionsWithoutConnecting` (seam) and `TestRealFIPSMode` (child process with `GODEBUG=fips140=on`: TLS 1.0/1.1 excluded without connecting, TLS 1.2/1.3 observed, X25519MLKEM768 negotiated, module version `latest`) |
| One connection per attempt (D-05) | `TestOneConnectionPerAttempt` (5 attempts → 5 accepts; SSL 3.0 → none) |
| Rejection specific to the offer | `TestRejectionIsSpecificToTheOffer` (TLS 1.3-only server: `tls12` rejected, `default` observed on the same server) |
| Generic `handshake_failure` is not a rejection | `TestRejectionIsSpecificToTheOffer/generic_handshake_failure_is_inconclusive` |
| Cancellation without leaks | `TestCancellationWithoutLeaks` (returns promptly; goroutine count back to baseline; 4 in-flight attempts `inconclusive`, the rest `not_attempted`) |
| Budgets and truncation | `TestTargetBudget`, `TestResolution` (`address_cap`) |
| Error classification table | `TestClassifyHandshakeTable` |
| Peer signature scheme never inferred | Not recorded anywhere; run and observation limitation `tls.peer_signature_scheme_unobservable` asserted in `TestObservedHandshakeRecordsWhatWasNegotiated` |
| No `go:linkname`, reflection or `unsafe` | `TestBoundaries` |
| Port ranges enforced (D-14, D-23) | `TestParseTarget`, `FuzzParseTarget`, `TestOptionsAndTargetsValidated` |
| Output is valid evidence | Every test validates with `Build`, the JSON Schema, a decode round trip and zero warnings |

## Defects found and fixed during PR-3 (in new code)

- `resolve` set its completion time in a deferred function without a named result, so DNS observations had no `completed_at`. Caught by evidence validation in the first test run.
- `ParseTarget` accepted brackets around IPv4 literals and DNS names (`[192.0.2.1]:443`). Caught by the negative table.
- **Found by CI on `windows-latest`** (run 47450339019, `ccd0314`): when a peer closes with unread data, the reset makes Winsock discard the pending bytes and report `WSAECONNABORTED` (10053). The classifier did not know that code, so it fell through to `handshake_error`. Aborts (10053; `ECONNABORTED` elsewhere) now map to `connection_reset`. The two test servers involved now read the ClientHello and half-close, so they test a clean EOF and real non-TLS bytes; a new `reset` case covers the abort path, and the classification table includes it.

## Not executed (not represented as passing)

- GitHub Actions for this commit: recorded after the push in [../ci/](../ci/README.md).
- Container build: not rerun locally (the probe is not linked into the CLI yet); CI builds both images.
- Real networks: by design. External interoperability stays manual.
