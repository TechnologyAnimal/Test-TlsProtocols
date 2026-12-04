# Phase 0 assessment — Test-TlsProtocols → cryptographic posture tool

| | |
|---|---|
| Prepared | 2026-12-04 (Claude Code, Opus 5.5) |
| Status | **For maintainer review.** No repository changes, branches, PRs, tags or releases were created. |
| Repository | https://github.com/TechnologyAnimal/Test-TlsProtocols |
| Base (pinned) | `feat/go-scanner-fips-ci` @ `6d94d9a55b78c138e43cba2c53bb7c9e17365322` |
| Local clone / worktree | `~/src/Test-TlsProtocols` (clone), `~/src/ttp-feat` (detached worktree at base) |
| Evidence | [`evidence/`](evidence/) — logs, reproduction harness, CBOM proof, Chrome Root Store analysis |
| Companion | [`RECONCILIATION.md`](RECONCILIATION.md) — proposed edits to the Phase 0 package and repo docs |

Code references link to the pinned base: `B = https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322`.

Legend: **[V]** verified by execution or primary source in this session · **[I]** inference from verified facts · **[U]** unverified.

---

## 1. Executive summary

1. **The package's direction is sound, but its central assumption — "evolve the existing Go branch" — does not hold at the engine level.** The branch is a single 3.2k-line commit (≈730 production LOC) that builds cleanly, passes its own tests, and is race-free **[V]**. Its result model is a per-protocol boolean, which cannot express the package's core invariants. 22 defects are confirmed, 3 of them false-green paths **[V]**: a `-fips` gate that exits 0 with no evidence, evidence attributed to the wrong host, and TLS 1.0/1.1 reported unsupported when the scanner runs in Go FIPS mode. **Recommendation:** keep the repository, history, Apache-2.0 licence, module path and legacy CLI flags. Replace the scanner engine, then put the legacy CLI back on the new engine as a façade.

2. **The Chrome rule is narrower in source and wider in impact than the package assumes.** The 2026-12-03 announcement gives a date (March 15, 2027) but no time, Chrome version, platform scope, local-root handling or alternate-path rule **[V]**. The Chrome Root Store contains only **3 P-256 roots of 95**, and the announced rule is not yet encoded in the store's data **[V]**. Mozilla's CCADB data lists **367 unexpired serverAuth-capable P-256 intermediates**, including Sectigo (252), DigiCert, Amazon and Google Trust Services WE1–WE5 **[V]**. Exposure is therefore mostly intermediate-level and visible from the presented chain. The core value is accurate chain-level CA-key inspection, not a Chrome trust emulator.

3. **CycloneDX 1.7 is deliverable now with the official Go SDK.** `cyclonedx-go v0.12.0` produced a CBOM that validates against the pinned official 1.7.2 schema with an independent validator, with zero dangling references and a negative control correctly rejected **[V]**. The SDK has no non-stdlib runtime dependencies and is Apache-2.0 **[V]**. Drop the "thin custom exporter" fallback. The package's mapping needs four corrections: deprecated fields, fingerprint semantics, the absence of a hybrid-group identifier, and curve aliasing (§7.3).

4. **Hybrid key-exchange detection is not a differentiator.** SSLyze 7.0.0 (2026-11-29) enumerates hybrid groups, and testssl.sh, tlsx and pqcutils all handle X25519MLKEM768 **[V]**. None of those TLS scanners emits CycloneDX **[V]**. The defensible position combines three things: network-observed CBOM, chain-level P-256 CA exposure with honest unknowns, and offline re-evaluation and diff.

5. **Time is the dominant risk.** It is 101 days until 2027-03-15, and operators need the tool weeks before that. The MVP must be cut harder than PRODUCT.md proposes (§9).

6. **Recommendation: conditional GO for Phase 1** (§12), on the revised MVP and PR plan, subject to 5 blocking decisions (§11). **NO-GO** for merging or releasing `feat/go-scanner-fips-ci` as-is.

---

## 2. Repository state and branch comparison [V]

| Ref | SHA | Date | Notes |
|---|---|---|---|
| `master` (default) | `acf58e8` | 2020-03-16 | PowerShell module only, v1.0.0. 11 merged PRs, 2 from an external contributor (Szeraax). |
| `origin/development` | `ec1e78e` | 2020-03-16 | 1 unmerged commit: PS `-IncludeCipherInfo` switch. **Superseded** by the feature branch, whose PS module always emits cipher fields. Nothing to salvage. |
| `origin/feat/go-scanner-fips-ci` | `6d94d9a` | 2026-04-07 | `master` + 1 commit, 23 files, +3204/−109. Go scanner, FIPS docs, CI, goreleaser, Dockerfiles; PS module bumped to 2.1.0. |

- No tags or releases exist, and the Go binary has never been released, so there are **no released Go API or CLI consumers**. 8 stars, 5 forks. Open issue #12 asks for full-URL input, which the branch partially addresses.
- The licence is Apache-2.0 on all three branches, and GitHub detects it as `apache-2.0`.
- **CI has never run on the feature branch.** `ci.yml` triggers only on push or PR to `master`/`main`, and `gh run list` returns no runs.
- **GitHub private vulnerability reporting is disabled** (`{"enabled":false}`), yet both the existing `SECURITY.md` and the package draft direct reporters to it.
- Proposed development branch: `phase1/walking-skeleton` from `6d94d9a`, in a separate worktree. **Not created** pending approval.

## 3. Current-state architecture [V]

```mermaid
flowchart TD
  A[main: flag parse] --> B{-input-file?}
  B -- yes --> C[parseInputFile CSV Server,Port]
  B -- no --> D[parseServer URL/host:port]
  C & D --> E[for each target, sequential]
  E --> F[scanner.Scan]
  F --> G[ResolveServer: IP→PTR name / host→joined A/AAAA string]
  G --> H[per port: TCP precheck to original input]
  H --> I[testProtocol × N: dial PTR/host name, min=max version, verify by default]
  I --> J[collectDetails: extra handshake with LOWEST successful version → leaf + suite]
  J --> K[Write text / JSON / CSV]
  K --> L[-fips: exit 2 only if a cipher was recorded and is non-approved]
```

- Packages: `cmd/test-tls-protocols` (356 LOC) and `pkg/scanner` (`scanner.go` 375, `output.go` 315). Stdlib only.
- Exported API: `Scanner`, `Options`, `ScanResult` and others. It also exports **mutable package-level maps and slices** (`SupportedProtocols`, `DeprecatedProtocols`, `FIPSApprovedCipherSuites`), which conflicts with AGENTS.md's "no global mutable configuration".
- Each probe costs a separate TCP connection. For 4 protocols, **6 connections** were observed: 1 precheck, 4 probes and 1 hidden detail handshake (R4).
- There is no `context`, no overall deadline and no cancellation. Worst-case time is targets × ports × (protocols + 2) × timeout.
- The PowerShell module is a separate, parallel implementation with **different semantics**: it reports `'unknown'` when unreachable, uses `Tls` rather than `Tls10`, and has a different FIPS suite list.

## 4. Baseline commands and outcomes

Environment: macOS 27.2.1 arm64, Go 1.27.1 (Homebrew). Full logs are in [`evidence/logs/`](evidence/logs/).

| Command | Result |
|---|---|
| `gofmt -l .` | **[V]** clean |
| `go build ./cmd/test-tls-protocols` | **[V]** ok |
| `go vet ./...` and `go vet -tags=integration ./...` | **[V]** clean |
| `go test -count=1 -v ./...` (Go 1.27.1) | **[V]** pass: 23 `TestUnit_*` + `TestParseServer` (10 subcases) |
| `GOTOOLCHAIN=go1.26.1 go test ./...` (declared `go 1.26.1`) | **[V]** pass |
| `go test -race ./...` | **[V]** pass, no races |
| `go test -coverprofile` | **[V]** 53.7% statements. `parseInputFile`, `parsePorts` and `main()` at 0%. |
| `GODEBUG=fips140=on go test ./pkg/scanner` | **[V]** pass. The suite never tests TLS 1.0/1.1 against a capable server, so the FIPS-mode false negative goes unseen (R13). |
| `GODEBUG=fips140=only go test ./pkg/scanner` | **[V] FAIL**: `panic: crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode` |
| `GOFIPS140=v1.0.0 go build` | **[V]** ok (`DefaultGODEBUG=fips140=on`) |
| Cross-build linux/darwin/windows × amd64/arm64, `CGO_ENABLED=0` | **[V]** all 6 ok |
| Two consecutive `-trimpath` builds | **[V]** bit-identical (`b5eb19fe…`) |
| PS module `Import-Module` (pwsh 7.6.6, offline) | **[V]** loads, exports `Test-TlsProtocols`, v2.1.0 |
| Reproduction harness, 14 cases, loopback only | **[V]** see §5 and `evidence/repro/` |
| `go test -tags=integration` | **Skipped.** Contacts google.com and github.com; external scanning is not authorized. |
| Pester suite | **Skipped.** Every test contacts google.com or 8.8.8.8; Pester is also not installed. |
| CI Docker smoke tests | **Skipped.** They scan github.com, and the Docker daemon is not running. |
| `staticcheck` 2025.1.1 (local) | **Blocked.** Too old for Go 1.27 export data (`export data version 4`). |
| `govulncheck` | **Blocked.** Fetching and running the tool was denied by the session's permission policy. |
| `golangci-lint` | Not installed and not run in CI. The config is v1 format (§5, D-20). |

## 5. Confirmed defects

Severity: **Critical** = can produce a false green on a security verdict · **High** = wrong or misattributed evidence · **Medium** = incorrect output or semantics · **Low** = robustness or hygiene. "R*n*" refers to cases in [`evidence/repro/repro_test.go`](evidence/repro/repro_test.go) and [`evidence/logs/repro.log`](evidence/logs/repro.log).

| ID | Sev | Defect | Location | Evidence |
|---|---|---|---|---|
| D-01 | **Critical** | Under `-fips`, the gate **exits 0 with no evidence**: closed port, untrusted certificate, or DNS failure. Verbose mode prints "All negotiated ciphers are FIPS 140-3 approved". | [main.go:157-161](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/cmd/test-tls-protocols/main.go#L157-L161), [main.go:226-235](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/cmd/test-tls-protocols/main.go#L226-L235) | R6: exit 0 in all three cases |
| D-02 | **Critical** | When the scanner runs in Go FIPS mode, a server that **accepts** TLS 1.0/1.1 is reported `false`. The client-side restriction surfaces as server behaviour. | [scanner.go:289-305](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L289-L305) | R13: `no supported versions satisfy MinVersion and MaxVersion` |
| D-03 | **Critical/High** | An IP target is **reverse-resolved, and the PTR name is used to dial, as SNI, and for verification**. Evidence is attributed to the input IP even when it came from another host. Whoever controls the PTR record can steer the scan to a different target (a scope risk). | [scanner.go:159-166](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L159-L166), [:286-292](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L286-L292) | R5: reported `IP=127.0.0.1`, certificate `CN=served-by-::1` from a different listener |
| D-04 | High | A hostname's addresses are joined into one string and the hostname is re-dialled for every probe. Per-address evidence is lost, and the TCP precheck targets a different name from the probes. | [scanner.go:170-174](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L170-L174), [:216](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L216) | Code + R5 |
| D-05 | High | Suite and certificate come from a **hidden extra handshake using the lowest successful protocol**, with no version recorded. The reported suite depends on runtime mode for the same server. | [scanner.go:239-250](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L239-L250), [:312-362](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L312-L362) | R4: TLS 1.0 suite `…AES_128_CBC_SHA` reported (GCM under FIPS mode); 6 connections for 4 probes |
| D-06 | High | Protocol outcome is a boolean. Unreachable, DNS failure, timeout, client-incapable, trust failure and genuine rejection all become `false`. This **regresses** the PowerShell tool, which reports `'unknown'` when it cannot connect. | [scanner.go:113-117](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L113-L117), [:219-227](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L219-L227) | R1, R2, R3 |
| D-07 | Medium | The default (validating) mode reports **certificate trust failure as protocol non-support**. The PowerShell default also flipped from "ignore validation" on `master` to "enforce", so internal and self-signed estates now show every protocol `False`. | [scanner.go:293](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L293); PS diff vs `master` | R2: `x509: certificate signed by unknown authority` → `Tls12=false, Tls13=false` |
| D-08 | Medium | SSL 3.0 is listed as testable, but Go cannot offer it, so the result is always `false`. | [scanner.go:28](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L28) | R1; `-list-protocols` |
| D-09 | Medium | Leaf only, SHA-1 thumbprint only, and no public key algorithm, size or curve. There is no chain and no SPKI hash. This **blocks the Chrome CA-key rule entirely.** Line 350 is a dead assignment (hex of the whole DER). | [scanner.go:346-359](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L346-L359) | Code |
| D-10 | Medium | The SHA-1 thumbprint panics the process under `fips140=only`. | [scanner.go:15-18](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L15-L18), [:358](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner.go#L358) | `evidence/logs/test-fips-only.log` |
| D-11 | Medium | Exit-code collision. A flag parse error exits **2**, the same code as "FIPS failure". DNS failure exits **0**, though the README says 1. | [README.md:117-123](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/README.md#L117-L123); [main.go:18-22](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/cmd/test-tls-protocols/main.go#L18-L22) | R12: `-version` → exit 2; R6 |
| D-12 | Medium | The JSON top-level type depends on result count (object for 1, array otherwise). JSON is hand-built, keys are dynamic, and `fipsCompliant` is always emitted. | [output.go:126-149](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/output.go#L126-L149) | R7 |
| D-13 | Medium | Control characters in the peer certificate subject reach the terminal raw (ANSI injection). | [output.go:228](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/output.go#L228) | R9: raw `ESC[2J` in output |
| D-14 | Low | CSV ports are not range-checked (70000 and −5 accepted and reported as "could not connect"). | [main.go:290-298](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/cmd/test-tls-protocols/main.go#L290-L298) | R11 |
| D-15 | Low | No version information. Goreleaser's `-X main.version/main.commit` targets variables that don't exist. | [.goreleaser.yml:11](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/.goreleaser.yml#L11) | R12; grep |
| D-16 | Low | No context, cancellation or overall budget; targets are scanned sequentially. | [main.go:139-164](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/cmd/test-tls-protocols/main.go#L139-L164) | Code |
| D-17 | Low | The `FIPSCompliant` label is derived from the cipher suite alone (ignoring group, certificate and module) and appears on every scan. | [output.go:104-106](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/output.go#L104-L106), [FIPS.md:60](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/FIPS.md#L60) | Code |
| D-18 | Low | Certificate export is non-atomic, mode 0644, and named from the PTR-derived FQDN. | [main.go:188-203](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/cmd/test-tls-protocols/main.go#L188-L203) | Code |
| D-19 | Doc | FIPS.md says TLS 1.0/1.1 are "prohibited per SP 800-52r2 as of January 2024" and that "FIPS 140-3 does not permit" them. In SP 800-52r2 §3.1, **January 1, 2024 is the TLS 1.3 support date**. Government-only servers "should not" use TLS 1.1 and "shall not" use TLS 1.0. Citizen-facing servers "may" enable TLS 1.0/1.1. FIPS 140-3 is a module standard, not a protocol policy. | [FIPS.md:73-80](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/FIPS.md#L73-L80) | SP 800-52r2 PDF §3.1 (extracted locally) |
| D-20 | CI | (a) Never executed on this branch. (b) Contacts public hosts: integration tests, Docker smoke test (github.com), Pester (google.com, 8.8.8.8). (c) No `permissions:` block in `ci.yml`. (d) Actions pinned by tag, not SHA. (e) `go-version-file` pins patch 1.26.1, so builds miss later security patches. (f) `.golangci.yml` is v1 format: v2.15.0 requires `version: "2"`, has removed `exportloopref`, merged `gosimple` into `staticcheck`, and `typecheck` can no longer be enabled. It is also not run in CI. (g) Release job has `contents: write` with no signing, SBOM or provenance. (h) `Dockerfile-go` runs as root with unpinned `alpine:3.20`; `Dockerfile` uses `powershell:latest`. | [ci.yml](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/.github/workflows/ci.yml), [release.yml](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/.github/workflows/release.yml), [.golangci.yml](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/.golangci.yml), [Dockerfile-go](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/Dockerfile-go) | `gh run list` empty; golangci-lint migration guide |
| D-21 | Process | The vulnerability-reporting channel named in SECURITY.md is disabled. | [SECURITY.md:5](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/SECURITY.md#L5) | GitHub API |
| D-22 | Tests | Unit tests depend on reverse DNS of 127.0.0.1 (→ `localhost`, dual-stack). All set `IgnoreCertValidation`, so the default path is untested. `TestUnit_ScanDeprecatedProtocolFails` **asserts** defect D-08. | [scanner_unit_test.go:137](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner_unit_test.go#L137), [:221-246](https://github.com/TechnologyAnimal/Test-TlsProtocols/blob/6d94d9a55b78c138e43cba2c53bb7c9e17365322/pkg/scanner/scanner_unit_test.go#L221-L246) | R5 (PTR), code |

**Rejected or corrected BASELINE-REVIEW hypotheses:**
- **IPv6 input works** (`::1`, `[::1]`, `[::1]:port`; R8).
- **No race and no unbounded goroutines.** Concurrency is ≤5 per target and targets are sequential (unbounded in time, not in goroutines).
- **Signature algorithm is not mislabelled as the key algorithm.** The gap is that the key is missing altogether (D-09).
- **The Go code does not advertise full cipher enumeration.**
- **"Claims remote compliance"** is partially confirmed: the code uses "FIPS 140-3 approved" vocabulary (D-17) but makes no module-validation claim.

## 6. Additional verified engine facts that change the specs

| Fact | Evidence | Spec impact |
|---|---|---|
| Over TCP, a peer's TLS alert is **not** `tls.AlertError`. It arrives as `*net.OpError{Op:"remote error"}` wrapping an unexported type. A TLS 1.2 group mismatch arrives as a generic `handshake_failure`. | [`evidence/logs/alert-classification.log`](evidence/logs/alert-classification.log) | `rejected` classification needs a small adapter (Op + alert text) pinned by per-Go-version tests. A group-specific rejection is **not attributable** from the alert, so record it as `inconclusive`. |
| `ConnectionState` exposes `CurveID`, `HelloRetryRequest`, `ECHAccepted` and `VerifiedChains`, but **not the peer's handshake signature scheme**. | `go doc crypto/tls ConnectionState` (1.27.1) | `tls-probing.md` must list the CertificateVerify signature scheme as "not observable". Key-vs-signature separation applies to certificates only. |
| Go 1.26 defaults include `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Go 1.27 adds `MLKEM1024` (514) and ML-DSA in `crypto/x509`, `crypto/tls` and `crypto/mldsa`. | `go doc`, `crypto/tls/defaults.go` | Go 1.27 can observe ML-DSA certificates and pure ML-KEM; supports ADR-010 below. |
| FIPS mode TLS allowlists: TLS 1.2/1.3 only; groups are hybrids, MLKEM1024 and P-256/384/521 (**no standalone X25519**); **peer certificates with RSA <2048 or non-NIST curves are refused.** | `crypto/tls/defaults_fips140.go` (1.27.1) | A restricted-mode scanner **cannot observe** some servers. Every affected probe must be `not_tested(capability)`, never `rejected`. |
| Default Go client key shares ≠ Chrome's ClientHello. | [I] | "Default profile" means "Go client profile". Never call it browser-equivalent. |

## 7. Standards validation matrix

| Topic | Source (version / date) | Verified facts | Status | Consequence |
|---|---|---|---|---|
| Chrome P-256 CA distrust | [blog.google, 2026-12-03, "Chrome Security Team"](https://blog.google/security/keeping-https-connections-safe-in-chrome/) | "As of March 15, 2027, Chrome **intends** to stop trusting CA keys using ECDSA P-256". Full-page interstitial for sites whose certificates "chain to an ECDSA P-256 CA". The operator check is whether "any certificate in their chain has an ECDSA P-256 CA key". Leaf P-256 is "strongly encourage[d]" to migrate (advisory). Recommends X25519MLKEM768 and a replacement from a "CNSA 1.0 compliant" CA. MTC support "very early next year". **No** time or timezone, Chrome milestone, platforms, enterprise/local-root handling, cross-sign or alternate-path behaviour, or root-vs-intermediate distinction. No link to a Root Program policy. | Announcement [V]; enforcement mechanics [U] | Rule = **any CA certificate key in the evaluated path, including the anchor**. Lifecycle `announced`. As-of comparisons are date-granular and labelled approximate. Report "exposure", never "Chrome will fail". Re-verify before release. |
| Chrome Root Store data | Chromium `net/data/ssl/chrome_root_store/` at main `e984fd0e`; textproto `version_major: 45`, last changed `772326f1` 2026-11-05; BSD-3-Clause (Chromium LICENSE) | 95 anchors: RSA 63, P-384 28, P-521 1, **P-256 3** (Amazon Root CA 3, GlobalSign ECC R4, e-Szigno 2017). All 3 **already** carry constraints: SCT-not-after 2027-09-14 (Amazon, GlobalSign) and 2026-09-30 (e-Szigno) for Chrome ≥153.0.8010.0. The March 2027 rule is **not encoded**. | [V] | An offline **anchor snapshot is deliverable** (pinned commit, hashes, NOTICE attribution). Chrome **verdict** is not deliverable: constraints, CT policy, AIA fetching, CRLSet and enterprise roots are not modelled. |
| P-256 intermediates | CCADB Mozilla "PublicAllIntermediateCertsWithPEMCSV", fetched 2026-12-04 | 411 unexpired P-256 intermediates; 367 serverAuth-capable or without EKU. Sectigo 252, DigiCert 37, Microsec 27, Amazon 25, GTS 10 (AE1, WE1–WE5). | [V] (Mozilla-trust approximation of Chrome) | Exposure is dominated by intermediates. The presented chain is usually sufficient, and missing intermediates make the result `unknown`. CCADB data licence [U]. |
| Go TLS API | Go 1.27.1 local docs and source | CurveID (1.25+), hybrid constants, HRR; no peer signature scheme; alert typing (§6). | [V] | §6 |
| Go FIPS 140-3 | [go.dev/doc/security/fips140](https://go.dev/doc/security/fips140); CMVP search, 2026-12-04 | Module v1.0.0: CMVP #5247 (2026-04-27), available in Go 1.24.8+, 1.25.2+, 1.26. Module v1.26.0: **CMVP #5581 (2026-11-13)**, available from **Go 1.26.12 / 1.27.5** / 1.28. `fips140=only` is "not intended to be used in production". crypto/tls "will ignore and not negotiate" non-approved parameters. Go states FIPS mode alone may not satisfy regulatory requirements. | [V] | The scanner can **report its own** mode (`crypto/fips140.Enabled/Version`). It must never imply anything about the remote module. The local toolchain (1.27.1) predates the v1.26.0-module availability. |
| CycloneDX 1.7 | `CycloneDX/specification` tag **1.7.2** (2026-09-17, `349314a9`); schema SHA-256 in [`evidence/cbom-proof/schema-sha256-1.7.2.txt`](evidence/cbom-proof/schema-sha256-1.7.2.txt) | draft-07 schema. `algorithmFamily` and `ellipticCurve` are **schema-enforced** registry enums. Deprecated: `curve`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, `cryptoRefArray` (replaced by `relatedCryptographicAssets`). `certificateProperties.fingerprint` is defined as a hash "of the certificate excluding its signature". `cipherSuite.tlsGroups` is a free string. `relatedCryptographicAsset.type` is free text. | [V] | §7.3 |
| CycloneDX Go SDK | `cyclonedx-go` **v0.12.0** (2026-08-22), Apache-2.0, `go 1.25` | `SpecVersion1_7` plus all 1.7 crypto fields. **No non-stdlib runtime deps.** Proof validated, with no deprecated fields emitted. | [V] | ADR-003 revision |
| CycloneDX CLI | v0.33.1 (2026-07-23) | Not executed. | [U] | Optional differential validator later. |
| NIST SP 800-52 | Rev. 2 (Aug 2019) PDF §3.1; landing-page planning note 2026-11-19 | Quotes in D-19. **Rev. 3 is planned** (TLS 1.2 to become "may"). | [V] | Do not hard-code the 800-52 suite list as "FIPS compliance". Version any federal pack. |
| golangci-lint | v2.15.0; migration guide | v2 config schema; `golangci-lint migrate`. | [V] | D-20 |
| RFC 8446/5280, IANA TLS registry, FIPS 203/204, NCCoE | — | Group codepoints taken from Go source (4587/4588/4589/514), not the IANA page. | Not re-fetched [U] | Low risk; verify in PR review. |
| Chrome Root Program policy page | — | Not fetched. | [U] | Re-check before release. |

### 7.3 Required corrections to the CBOM mapping

1. Use `relatedCryptographicAssets` (types `publicKey`, `signatureAlgorithm`, `certificate`, `keyExchange`, documented as our vocabulary). Never emit the deprecated fields.
2. Put the full-DER SHA-256 in the component's `hashes`. **Leave `certificateProperties.fingerprint` unset** until its "excluding signature" semantics are clarified upstream, or populate it with the TBSCertificate hash and document that choice. Raise an upstream issue.
3. Hybrids: the registry has **no hybrid group identifier**. Represent X25519MLKEM768 as an `algorithm` with `primitive: combiner`, with dependencies on ECDH/`other/Curve25519` and ML-KEM (`parameterSetIdentifier: 768`), plus the IANA name in `cipherSuites[].tlsGroups`. Label this non-canonical. (Validated in the proof.)
4. Curves: emit `nist/P-256` and `nist/P-384` canonically. Document the registry aliases (`secg/secp256r1`, `x962/prime256v1`) for consumers.
5. bom-refs are deterministic (`cert:sha256:<der>`, `key:spki-sha256:<spki>`). Per-address and SNI context goes into service `properties` under a namespaced prefix. Findings never go into the CBOM.

## 8. Competitive evidence

| Project | Version / licence | Verified evidence | Implication |
|---|---|---|---|
| SSLyze | 7.0.0 (2026-11-29), AGPL-3.0 | Release note: `--supported_groups` tests "Post-Quantum/hybrid key exchange groups such as X25519MLKEM768". 0 code hits for "cyclonedx". | Hybrid enumeration is already done well. Do not copy code (AGPL). |
| testssl.sh | 3.2.5 (2026-11-04), GPL-2.0 | X25519MLKEM768 in code; 3.3dev adds LibreSSL MLKEM. 0 "cyclonedx" hits. | Breadth leader; no CBOM. |
| tlsx | 1.5.0, MIT, Go | X25519MLKEM768 in code; 0 "cyclonedx" hits. | Closest Go peer for scale. |
| pqcutils (pqcscan) | 0.8.0, BSD-2 | PQC-focused scanner; 0 "cyclonedx" hits. | Niche overlap. |
| CBOMkit / cbomkit-theia / sonar-cryptography | 2.3.0 / 1.1.2 / 1.7.0, Apache-2.0 (moved from `IBM/` to the `cbomkit` org) | CBOM from source code and containers. | **Complementary.** A network-observed CBOM could feed CBOMkit; treat it as an interop target. |
| Syft, Trivy | 1.57.2, 0.77.0 | CBOM capability **not verified** (GitHub code-search rate limit). | [U] |
| OPA | 1.23.0 | — | Confirms ADR-004: no general policy engine in v0.1. |

**Differentiation verdict:**
- **H3 (standard CBOM from network observation): verified gap** among the TLS scanners checked.
- **H1 (honest unknowns) and H2 (offline re-evaluation): plausible, unproven.** Do not claim them.
- **H4 (single binary, no cloud): commodity.**
- **Hybrid detection: not a differentiator.**
- **New, and the strongest near-term hook:** P-256 CA exposure across the *intermediate* layer, with explicit Chrome-verdict uncertainty. This window will narrow as incumbents add checks.

The identical-fixture comparison asked for in PRODUCT.md was **not performed**. It is proposed as a Phase 3 spike.

## 9. Revised MVP (v0.1)

**Must ship:**
- `scan <host[:port]>` with `--sni`, `--ip` and `--targets <csv>`. Reuse the existing CSV header (`Server,Port`) and add optional `SNI,IP`. Port range is validated.
- All resolved addresses (cap 16, truncation recorded) and a bounded worker pool with `context` deadlines.
- **One handshake per (address, profile)**, using `InsecureSkipVerify` for capture only. Profiles: Go default (TLS 1.2–1.3) and version probes TLS 1.0/1.1/1.2/1.3 (min=max). SSL 3.0 = `not_tested(client_incapable)`.
- Evidence: full presented chain (DER), key algorithm/size/curve per certificate, signature algorithm, SHA-256 of DER and SPKI, negotiated version/suite/CurveID/ALPN/HRR, outcome + reason, scanner build and `crypto/fips140` mode.
- Chain analysis: `x509.Verify` against **(a)** the embedded, pinned Chrome Root Store anchor set (labelled approximation) and **(b)** system roots (labelled). Record every returned path. No AIA, CT or revocation fetching.
- Rules, as typed Go code with versioned metadata:
  - `CHROME-P256-CA-001` (announced)
  - `CHROME-P256-LEAF-002` (advisory)
  - `PQC-KEX-001` (observation)
  - `TLS-LEGACY-001`
  - `CERT-EXPIRY-001`
  - `CERT-NAME-001`
  - `CERT-TRUST-001` (per named trust profile)
- `evaluate <evidence.json> [--as-of]` runs offline. `export --format cyclonedx` emits 1.7 via `cyclonedx-go`. `diff before after` is minimal: new / resolved / persisting / unknown, with "resolved" requiring comparable evidence. `version` is included.
- Exit codes as in `cli.md` for the new subcommands. Text and native JSON output, atomic file writes, terminal sanitization.
- **Legacy flag mode is rebuilt on the new engine** with documented semantic fixes (§11 D2), and gets golden tests.

**Deferred to v0.2+:**
- Hybrid group enumeration
- Restricted FIPS build and profile
- Evaluation of Chrome Root Store constraints (SCT/version)
- Data-driven policy packs and local pack files
- CSV output for the new commands
- `capabilities` command
- `--require-complete`
- Exceptions
- Runtime JSON-Schema validation of native evidence (schema is validated in tests only)
- PQC-AUTH-001 as a rule (stays as inventory data)
- Performance SLOs
- PowerShell parity

## 10. Recommended ADR changes

| ADR | Package position | Recommendation |
|---|---|---|
| 001 | Evolve existing Go branch | **Revise:** "Keep repository, history, licence, module path and legacy flags; **replace the scanner engine**; re-host the legacy CLI as a façade on the new engine." Rationale: D-01–D-09; ~730 LOC; no released consumers. |
| 002 | Modular monolith | Accept. |
| 003 | Native evidence + CycloneDX 1.7 | **Revise:** adopt `cyclonedx-go v0.12.0`; pin schema 1.7.2 by hash; apply §7.3 mapping rules; use `santhosh-tekuri/jsonschema` as a **test-only** validator. |
| 004 | Typed predicates configured by data | **Revise:** v0.1 rules are Go code with versioned metadata (ID, semver, source URL/date, lifecycle). No pack file format until a second policy source exists. |
| 005 | Explicit trust snapshots | **Revise:** embed a pinned Chrome Root Store anchor set (Chromium commit + SHA-256s, BSD-3 NOTICE). Use it only for "chains to a CRS anchor" and anchor key type; **never output a Chrome verdict**; record constraints but do not evaluate them in v0.1. |
| 006 | Discovery vs restricted mode | **Revise:** v0.1 is discovery mode only. Always report the scanner's `crypto/fips140` state. Remove "FIPS compliant" vocabulary from new outputs; legacy field kept and documented. Restricted mode is v0.2, with `not_tested` semantics (§6). |
| 007 | Explicit targets, offline defaults | Accept, and **add:** "Never derive dial address, SNI or verification name from PTR records." |
| 008 | Preserve Apache-2.0 and CLI compatibility | Accept, with the explicit legacy-semantics decision (§11 D2). |
| 009 | No database | Accept. |
| **010 (new)** | — | **Minimum Go 1.27; build with the latest patch** (no patch pinning in CI). Go 1.26 is expected to lose support when 1.28 ships (~Feb 2027, per Go's two-release policy) [I]; 1.27 also adds ML-DSA/MLKEM1024 observability and the v1.26.0 FIPS module (1.27.5+). |
| **011 (new)** | — | **New code under `internal/` only** (`evidence`, `probe`, `chain`, `policy`, `cbom`). No new public Go API in v0.1; `pkg/scanner` deprecated. |
| **012 (new)** | — | Native evidence contract: Go types are authoritative; a JSON Schema is published and validated in tests; at runtime, reject an unknown major version and tolerate unknown fields within a major. |

## 11. Outstanding decisions (maintainer)

Blocking (B) decisions must be made before PR-2.

| # | Decision | Recommendation | Blocking |
|---|---|---|---|
| D1 | Replace the engine behind a legacy façade, or patch incrementally | Replace (ADR-001 revision) | **B** |
| D2 | Legacy Go output semantics: emit `"unknown"` (string, matching PowerShell) instead of `false` when not observed; probe with capture-mode verification and add a separate `CertificateValid` field | Yes. The Go binary was never released, so the breakage is acceptable. | **B** |
| D3 | Minimum Go 1.27 | Yes | **B** |
| D4 | Adopt `cyclonedx-go` (runtime) and `jsonschema` (test-only) | Yes | **B** |
| D5 | Embed Chrome Root Store anchors (BSD-3 attribution) | Yes, with maintainer or legal confirmation of NOTICE handling | **B** |
| D6 | PowerShell module: maintenance freeze; revert the default-validation flip or document it as breaking | Freeze and document; decide on the revert | |
| D7 | Branch strategy: work on `phase1/*` from `6d94d9a`, or merge `feat` → `master` first. CI currently cannot run on the feature branch. | Branch from `6d94d9a`; widen CI triggers in PR-1 | |
| D8 | Enable GitHub private vulnerability reporting | Yes (repository setting; maintainer action) | |
| D9 | Product and binary name before the first release | Decide before v0.1.0. Renaming after release is costly. | |
| D10 | v0.1 target date versus 2027-03-15 | Release candidate before mid-February 2027 | |
| D11 | Effective-date semantics for a date-only Chrome announcement | Treat as a date; evaluate at 2027-03-15 00:00 UTC; label "approximate, per announcement" | |

## 12. Prioritized PR plan

Complexity: S < 300 LOC, M 300–800, L > 800 (rough, including tests). Every PR follows AGENTS.md: pre-PR report, exact commands, no network tests, revert-only rollback.

```mermaid
flowchart LR
  P1[PR-1 CI + characterization] --> P2[PR-2 evidence]
  P2 --> P3[PR-3 probe]
  P2 --> P4[PR-4 chain + CRS anchors]
  P4 --> P5[PR-5 policy]
  P3 & P5 --> P6[PR-6 CLI scan/evaluate/version]
  P2 & P4 --> P7[PR-7 CBOM 1.7]
  P5 --> P8[PR-8 diff]
  P6 --> P9[PR-9 legacy façade]
  P6 & P7 & P8 & P9 --> P10[PR-10 release hardening]
```

| PR | Scope | Size | Acceptance gate (tests) | Rollback |
|---|---|---|---|---|
| **PR-1** | CI: `permissions: contents: read`, SHA-pinned actions, triggers on all PRs, latest Go 1.27 patch, `-race`, govulncheck, golangci v2 config. Move public-network tests to a manual `workflow_dispatch` job. **Characterization golden tests** of current legacy output on loopback fixtures, with known-wrong cases marked `// D-xx`. | S | CI green with no outbound network; goldens committed | Revert |
| **PR-2** | `internal/evidence`: Run, Target, Observation, Certificate, Path, Finding; outcome/reason enums; deterministic IDs (length-delimited tuples); JSON round-trip; schema file plus test validation. | M | Round-trip, golden JSON, ID stability/collision, unknown-major rejection, unknown-field tolerance | Revert (no consumers) |
| **PR-3** | `internal/probe`: explicit IP+SNI dial, one handshake per profile, capture-only verification, alert adapter (§6), bounded pool, context budgets, truncation markers. | L | Loopback fixtures: TLS 1.0–1.3 servers, hybrid vs classical, refused, timeout, EOF, cancellation (no goroutine leak via `goleak`-style check or `runtime.NumGoroutine`), dual-stack PTR trap (R5), FIPS-mode `not_tested` (R13), connection count = profiles | Revert |
| **PR-4** | `internal/chain`: per-certificate key and signature facts; `x509.Verify` against embedded CRS anchors and system roots; all paths; anchor-provenance file + update script (offline-verifiable hashes). | M | Fixtures: P-256 intermediate under P-384 root; P-256 root not on the wire; cross-signed affected and unaffected paths; missing intermediate → indeterminate; expired; wrong SAN | Revert |
| **PR-5** | `internal/policy`: 7 rules, pure `Evaluate(evidence, ctx)`; lifecycle; severity orthogonal to status. | M | Every rule: pass / fail / unknown / n.a. fixtures; **zero false-pass on the negative set**; determinism with fixed as-of | Revert |
| **PR-6** | CLI `scan`/`evaluate`/`version`; text/JSON rendering, sanitization, atomic writes, exit codes; dispatch keeps the legacy `-flag` mode untouched. | M | CLI goldens; exit-code matrix; hostile-string fixture (R9); `evaluate` passes with networking disabled | Revert |
| **PR-7** | `internal/cbom` via `cyclonedx-go`; §7.3 rules. | M | Fixtures from `cyclonedx.md`; schema validation against pinned 1.7.2; ref integrity; deterministic output; registry negative control | Revert |
| **PR-8** | `diff`: stable finding identity; comparable-coverage rule. | S–M | Removed-vs-resolved; unscanned endpoint; policy-version change flagged | Revert |
| **PR-9** | Legacy façade on the new engine; D2 semantics; remove old engine internals; deprecate `pkg/scanner`. | M | PR-1 goldens updated **only** for documented `D-xx` fixes; README migration note | Revert to the PR-1 engine |
| **PR-10** | goreleaser version info, SBOM, cosign keyless signing + provenance attestations, non-root distroless image pinned by digest, release docs. | M | Dry-run release artifacts verified locally; no publish | Revert |

**Phase 2 (after v0.1):** hybrid group enumeration (single-group offers per Go-supported group); restricted FIPS build; CRS constraints; batch benchmarks (1,000 loopback endpoints, recorded CPU, memory and FDs); CSV outputs; `capabilities`; data-driven packs if demanded.

## 13. GO / NO-GO

**Conditional GO for Phase 1**, scoped to §9 and §12.
- **Conditions:** decisions D1–D5, plus acceptance of the ADR revisions in §10.
- **Immediately actionable after approval:** PR-1 and PR-2. Both are low-risk and independent of the open product questions.
- **NO-GO** for merging or releasing `feat/go-scanner-fips-ci` in its current form: D-01, D-02, D-03.
- **NO-GO** for any messaging that implies Chrome-verdict parity or FIPS compliance.

## 14. Not validated in this session

- `govulncheck`: blocked by the session's permission policy. `golangci-lint`: not installed. `staticcheck`: local version incompatible. Docker builds: daemon down. Pester and integration tests: external hosts, not authorized.
- Chrome enforcement mechanics: time of day, versions, platforms, enterprise roots, alternate paths. The Root Program policy page was not read.
- Whether Chrome intermediates match Mozilla's CCADB intermediates; the CCADB data licence.
- Per-file licence headers of the Chromium root-store files. Only the repository LICENSE was checked.
- Syft and Trivy CBOM capability; a feature-by-feature comparison of competitors on identical fixtures.
- cyclonedx-cli differential validation and consumer round-trip (e.g. CBOMkit import).
- IANA registry entries and RFC errata (Go constants were used).
- Alpine 3.20 end-of-life date. The exact Go 1.26 end-of-support date is inferred from policy.
- Any performance or throughput figure. None was measured, and none is claimed.
- Whether the AGPL/GPL tools may be used in an optional differential lab (running them is fine; code reuse is not).
