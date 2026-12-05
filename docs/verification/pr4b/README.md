# PR-4b verification record

Executed locally on 2026-12-04 (UTC 2026-12-05) in the `phase1/walking-skeleton` worktree with `go version go1.27.4 darwin/arm64`. Network access was used only by `tools/chrome-root-store/update.sh`, which fetched three files and the licence from chromium.googlesource.com, and by `make vuln`. Tests are offline.

| Check | Command | Result | Log |
|---|---|---|---|
| Dataset fetch | `tools/chrome-root-store/update.sh e984fd0e35c150d73c1ae4a2752ca491cf44c00d` | v45. Upstream `root_store.textproto` and `root_store.certs` SHA-256 match the Phase 0 provenance (`4a9d68df…1934`, `88fdf305…dd81`) | [../../../internal/chain/data/chrome-root-store/provenance.json](../../../internal/chain/data/chrome-root-store/provenance.json) |
| Format, vet | `make fmt-check vet`; `GOOS=windows go vet ./internal/...`; `GOOS=linux go vet ./internal/...` | Pass | [fmt-vet.txt](fmt-vet.txt) |
| Tests | `go test -count=1 -v ./...` | 223 passed, 0 failed, 1 skipped (`TestGenerateFixtures`) | [test.txt](test.txt) |
| Race | `go test -race -count=1 ./...` | Pass | [race.txt](race.txt) |
| Repeat | `go test -count=5 ./internal/chain` | Pass | [repeat.txt](repeat.txt) |
| Coverage, `internal/chain` | `go test -coverprofile` | 93.2% | [coverage.txt](coverage.txt) |
| Fuzz | `go test -fuzz '^FuzzParseTextproto$' -fuzztime 60s ./internal/chain` | Pass, 4.4M execs | [fuzz.txt](fuzz.txt) |
| Lint | `make lint` | 0 issues | [lint.txt](lint.txt) |
| Vulnerabilities | `make vuln` | None found | [govulncheck.txt](govulncheck.txt) |
| Cross-builds, reproducibility | `make build-all`, `make repro-check` | Pass; bit-identical | [build-all.txt](build-all.txt), [repro-check.txt](repro-check.txt) |

A first local run used `GOTOOLCHAIN=local`, which on this machine selects Homebrew go1.27.1. That run's govulncheck reported GO-2026-6809 (crypto/x509) and GO-2026-6607 (crypto/tls), both fixed in the pinned go1.27.4. All logs above come from the rerun on go1.27.4, which is what the module's `toolchain` line and CI use.

## Acceptance

| Case | Test |
|---|---|
| Embedded files match `provenance.json` byte for byte; the textproto is verbatim upstream; the URL pins the commit | `TestChromeRootStoreFilesMatchProvenance` |
| 110 TLS anchors (95 + 15 `tls_trust_anchor`); sorted; digest; provenance fields; spot checks for Amazon Root CA 3 (constrained) and GTS WR2 (trusted intermediate); 44 constrained and 15 flagged entries; every embedded certificate is referenced; EUTL-only certs are not anchors | `TestChromeRootStoreProfile` |
| Callers get copies; the cache cannot be mutated | `TestChromeRootStoreReturnsCopies` |
| Usable in `AddTrustPaths`; a private PKI is `indeterminate` (anchor failed); output validates | `TestChromeRootStoreInEvidence` |
| Strictness: 19 malformed datasets and provenance files are rejected, each for the intended reason (logged) | `TestLoadChromeRootStoreRejects` |
| Textproto reader: comments, escapes, nesting bound, syntax errors | `TestParseTextproto`, `FuzzParseTextproto` |
| No network, host trust store or other internal package | `TestBoundaries` (unchanged) |

## Not executed

- CI for this commit: see [../ci/](../ci/README.md) after the push. The Windows job is the check that `.gitattributes` keeps the dataset byte-exact under `core.autocrlf=true`; this was not simulated locally.
- No real endpoint was tested under the Chrome profile (no external hosts). A valid path to a real Chrome anchor is therefore not exercised. Path building itself is covered by the PR-4a tests with a generated PKI.
- Release packaging of `NOTICE` and the Chromium `LICENSE`: PR-10.
