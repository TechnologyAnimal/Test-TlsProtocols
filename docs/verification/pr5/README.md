# PR-5 verification record

Executed locally on 2026-12-04 in the `phase1/walking-skeleton` worktree with `go version go1.27.4 darwin/arm64`. Tests are offline: the PKI and evidence are generated in tests. The network was used only by `make vuln`.

| Check | Command | Result | Log |
|---|---|---|---|
| Format, vet | `make fmt-check vet`; `GOOS=windows go vet ./internal/...`; `GOOS=linux go vet ./internal/...` | Pass, after `gofmt` was applied to two new files | [fmt-vet.txt](fmt-vet.txt) |
| Tests | `go test -count=1 -v ./...` | 268 passed, 0 failed, 1 skipped (`TestGenerateFixtures`) | [test.txt](test.txt) |
| Race | `go test -race -count=1 ./...` | Pass | [race.txt](race.txt) |
| Repeat | `go test -count=5 ./internal/policy` | Pass | [repeat.txt](repeat.txt) |
| Coverage, `internal/policy` | `go test -coverprofile` | 94.2% | [coverage.txt](coverage.txt) |
| Fuzz | `go test -fuzz '^FuzzEvaluate$' -fuzztime 60s ./internal/policy` | Pass, 2.9M execs | [fuzz.txt](fuzz.txt) |
| Lint | `make lint` | 0 issues | [lint.txt](lint.txt) |
| Vulnerabilities | `make vuln` | None found | [govulncheck.txt](govulncheck.txt) |
| Cross-builds, reproducibility | `make build-all`, `make repro-check` | Pass; bit-identical | [build-all.txt](build-all.txt), [repro-check.txt](repro-check.txt) |

## Mandatory fixtures (testing.md) covered here

| Fixture | Expected | Test |
|---|---|---|
| P-256 intermediate, P-384 leaf, RSA root | CA exposure `fail` despite the leaf curve; finding `announced`, 2027-03-15, still announced after the date | `TestP256IntermediateDespiteLeafCurve` |
| P-256 root not on the wire, root in the profile | Affected path; the anchor is named | `TestP256AnchorNotPresented` |
| P-256 leaf only; P-384/RSA CAs | Advisory leaf `fail` (severity info); CA rule `pass` | `TestP256LeafOnly` |
| No Chrome-dataset path; completeness established / not established | `not_applicable` / `indeterminate` (also with the real embedded dataset) | `TestChromeIncompleteAndUnrelated` |
| Missing intermediate or missing anchor | `indeterminate`, never `pass` | `TestChromeIncompleteAndUnrelated`, `TestCertTrust` |
| Cross-signed affected and unaffected paths | Separate `fail` and `pass` results | `TestCrossSignedPathsSeparate` |
| Expired, future-dated, wrong SAN | Specific `fail`; day-granularity edges; warning window | `TestCertExpiry`, `TestCertName`, `TestCertTrust` |
| TLS 1.3 hybrid / classical / timeout | `pass` / `fail` with the "does not show" caveat / `indeterminate` | `TestPQCKex` |
| TLS 1.0 accepted; FIPS-mode scanner | `fail`; `not_evaluated` (`scanner_could_not_test`), never `rejected`-based `pass` | `TestTLSLegacy` |
| TLS13-SUPPORT-001 outcomes and lifecycle switch on 2030-01-02 | Per policy.md | `TestTLS13Support` |
| IR8547-ALG-001: classical, hybrid, ML-DSA, RSA-1024 | `fail` / `pass` / `pass` / "below current minimums"; `effective` from 2031-01-01 | `TestIR8547`, `TestIR8547MLDSA` |
| DNS failure | `indeterminate` under every rule | `TestUnresolvedTarget` |
| Zero false-pass negative set | No `pass` or `fail` when nothing was observed | `TestNoPassWithoutObservation` |
| Determinism, purity, round trip, digest | Identical bytes; evidence unchanged; decoded assessment validates; digest covers selection and context | `TestDeterministicAndPure` |
| Bad input | Invalid evidence, context or rule selection is an error | `TestEvaluateRejects`, `TestCertTrust` |
| No I/O, clock or other internal package | Enforced | `TestBoundaries` |

## Not executed or limited

- Nothing for CI: run 47488712252 passed all 8 jobs; see [../ci/](../ci/README.md).
- `FuzzEvaluate` mutates JSON, so few inputs survive decoding and validation (5 corpus entries after 60 s). It shows only that valid documents never make `Evaluate` panic or emit an invalid assessment. It is not deep coverage of the rules; the table tests above provide that.
- No golden assessment file is committed, because the fixtures use freshly generated keys. Determinism is tested by evaluating twice.
- Exit-code gating (`--fail-on`, the advisory flag) is PR-6. The policy only records the metadata.
- Sources were not re-fetched for this PR. They are the 2026-12-04 verified sources in [../../research/US-FEDERAL-PQC.md](../../research/US-FEDERAL-PQC.md) and policy.md. The RFC 5280, 8996 and 9525 and FIPS 203 dates are standard bibliographic dates and were not re-checked online.
