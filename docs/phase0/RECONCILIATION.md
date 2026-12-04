# Documentation reconciliation (proposed — not applied)

Scope: the Phase 0 package (`/Users/me/cryptoscope/*.md`, `docs/**`) and existing repository docs at `6d94d9a` (`README.md`, `FIPS.md`, `SECURITY.md`). Each entry gives the action, the exact text to change, and the evidence. IDs (D-xx, ADR-xxx, §n) refer to [PHASE0-ASSESSMENT.md](PHASE0-ASSESSMENT.md).

Conflicts with repository instructions: **none found**. The repository has no AGENTS.md, CLAUDE.md, CONTRIBUTING or CODEOWNERS. Its only policy text is `SECURITY.md`, which conflicts with GitHub settings (see R-SEC).

## A. Phase 0 package

| File | Action | Proposed change | Basis |
|---|---|---|---|
| START-HERE.md | Modify | Replace "Verification limits" with: "Branch fetched and pinned at `6d94d9a`; baseline executed 2026-12-04; see assessment/PHASE0-ASSESSMENT.md §4, §14 for verified vs unverified items." | §2, §4 |
| PRODUCT.md | Modify | Under "Differentiation hypotheses", add: "Hybrid key-exchange detection is **not** a differentiator (SSLyze 7.0.0 `--supported_groups`, testssl.sh, tlsx). Verified gap: none of the TLS scanners checked emits CycloneDX." Replace the v0.1 scope paragraph with §9 "Must ship"; move deferred items into Non-goals for v0.1. | §8, §9 |
| PRODUCT.md | Modify | Under Mission, add: "Chrome exposure is concentrated in P-256 **intermediates** (367 serverAuth-capable in CCADB/Mozilla data vs 3 P-256 roots in the Chrome Root Store)." | §7 |
| ARCHITECTURE.md | Modify | Replace "Proposed layout" with: "Retain `cmd/test-tls-protocols`. New code in `internal/{evidence,probe,chain,policy,cbom}`. Scheduling lives inside `probe` (a worker pool, not a package). Report rendering lives in `cmd`. `pkg/scanner` is deprecated, and legacy flags are served by a façade over `probe`." | ADR-011 |
| ARCHITECTURE.md | Modify | Under Dependencies, replace "native CurveID is available since 1.25" and the SDK sentence with: "Minimum Go 1.27, built with the latest patch. CycloneDX via `github.com/CycloneDX/cyclonedx-go` v0.12.0 (verified 1.7 output; no runtime deps). Schema validation (`santhosh-tekuri/jsonschema/v6`) is test-only." | ADR-003, ADR-010 |
| ARCHITECTURE.md | Modify | Under "Trust and policy distribution", add: "Chrome Root Store anchors are embedded from a pinned Chromium commit (BSD-3, NOTICE). They establish anchor identity and key type only; Chrome constraints are recorded but not evaluated in v0.1; no Chrome verdict." | ADR-005 |
| AGENTS.md | Add 1 invariant | "Never derive dial address, SNI or verification name from reverse DNS." | D-03 |
| ROADMAP.md | Modify | Phase 1 row → "PR-1..PR-9 (assessment §12)". Phase 2 row: add "hybrid group enumeration, restricted FIPS build, CRS constraints". Add the line: "Release-candidate target before mid-February 2027 (decision D10)." | §9, §12 |
| BACKLOG.md | Replace table | Replace with the §12 PR-1..PR-10 table. Mark P0-01 done (this assessment) and P0-02 awaiting review. | §12 |
| docs/adr/0001-foundation.md | Modify rows | Apply §10: revise 001, 003, 004, 005, 006, 007; add 010, 011, 012. Keep status "proposed" until approved. | §10 |
| specifications/evidence-model.md | Modify | (1) The Observation entity gains `alpn`, `hello_retry_request`, `curve_id` (IANA numeric + name), `outcome_reason` (enum: `client_incapable`, `scope`, `capability_restricted_mode`, `dns`, `connect`, `timeout`, `canceled`, `tls_alert:<name>`, `trust_capture_error`, `parse`, `limit`). (2) The Run entity gains `scanner_fips140: {enabled, module_version}`. (3) Add: "The peer CertificateVerify signature scheme is not observable with Go crypto/tls and must not be inferred." (4) Schema policy per ADR-012. | §6, ADR-012 |
| specifications/tls-probing.md | Modify | Add a **Go 1.27 capability notes** subsection: CurveID/HRR/ECH available; no peer signature scheme; remote alerts arrive as `*net.OpError{Op:"remote error"}`, not `tls.AlertError`, so classification needs an adapter with per-Go-version tests; a TLS 1.2 group mismatch surfaces as generic `handshake_failure` → `inconclusive`; FIPS mode refuses TLS 1.0/1.1, standalone X25519 and some peer certificate keys (RSA<2048, non-NIST curves) → `not_tested(capability_restricted_mode)`. Under Hybrid profiles, add `MLKEM1024` and `SecP384r1MLKEM1024`. | §6 |
| specifications/tls-probing.md | Modify | Under FIPS, replace "Read Go FIPS documentation and applicable CMVP listing" with the verified facts: module v1.0.0 = CMVP #5247; v1.26.0 = CMVP #5581, available from Go 1.27.5; `fips140=only` is not for production. | §7 |
| specifications/policy.md | Modify | Replace "validate exact UTC/version/platform scope" with: "The 2026-12-03 announcement states date only (March 15, 2027), 'intends to', with no version, platform, local-root or alternate-path detail. Rule = any CA certificate key (including the anchor) in an evaluated path is ECDSA P-256. Lifecycle `announced`. Effective comparison at 2027-03-15T00:00:00Z, labelled approximate (decision D11)." Add: "The Chrome Root Store currently constrains its 3 P-256 roots with SCT cut-offs of 2026-09-30 and 2027-09-14 (Chrome ≥153.0.8010.0). These are distinct from the announced rule; record them as informational." | §7 |
| specifications/policy.md | Modify | Under "Policy bundles": v0.1 rules are Go code with versioned metadata; drop "local pack explicitly selected" from v0.1. Drop PQC-AUTH-001 as a rule; keep it as inventory. | ADR-004, §9 |
| specifications/cyclonedx.md | Modify table | Certificate row: "`hashes` = SHA-256 of DER; `certificateProperties.fingerprint` **unset** (1.7 defines it as excluding the signature; ambiguous); key and signature algorithms via `relatedCryptographicAssets`." Algorithm row: "`ellipticCurve` (not deprecated `curve`), canonical `nist/P-256`." Add a hybrid row per §7.3(3). Add: "Never emit deprecated `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, `cryptoRefArray`." Sources: pin spec tag `1.7.2` (`349314a9`) and the schema SHA-256s in `evidence/cbom-proof/schema-sha256-1.7.2.txt`. | §7.3 |
| specifications/cli.md | Modify | `scan tls` → `scan` (single protocol in v0.1; avoid a speculative noun). Dispatch rule: argv[1] is a known subcommand → new CLI; else legacy flag mode. Legacy exit codes are documented as-is (`2` is overloaded by flag-parse errors, D-11) and deprecated. Remove `capabilities`, `--require-complete` and `--format csv` from v0.1. Targets CSV: accept the legacy `Server,Port` header plus optional `SNI,IP,Owner`. | §9, D-11 |
| specifications/testing.md | Modify | Add: "The v0.1 lab is pure-Go loopback (TLS 1.0–1.3, hybrids, synthetic PKI are all constructible with crypto/tls and crypto/x509). OpenSSL/testssl/SSLyze are optional differential tools only." Add fixtures: dual-stack PTR trap (R5), FIPS-mode version probe (R13), connection-count assertion (R4), ANSI subject (R9). Note that the existing tests depend on reverse DNS of 127.0.0.1 and must stop. | D-22, §5 |
| specifications/release.md | Modify | Add explicit items: CI triggers cover PR branches; no patch-pinned Go; golangci v2 config; private vulnerability reporting enabled before publishing SECURITY.md. | D-20, D-21 |
| threat-model/THREAT-MODEL.md | Add rows | "Reverse-DNS steering of dial/SNI" → never use PTR; test R5. "Exit-code confusion as CI-gate bypass" → distinct codes and a shell exit-code matrix test. "Scanner crypto-mode false negatives" → `not_tested` + run metadata. | D-01, D-02, D-03, D-11 |
| research/SOURCES.md | Modify | Add verified versions and dates from §7 and §8 (cyclonedx-go v0.12.0, spec 1.7.2, cyclonedx-cli v0.33.1, SSLyze 7.0.0, testssl 3.2.5, tlsx 1.5.0, CBOMkit org move, Chromium CRS commit, CCADB report URL, SP 800-52r3 planning note, golangci-lint v2.15.0). Replace `IBM/cbomkit` with `cbomkit/cbomkit`. | §7, §8 |
| research/BASELINE-REVIEW.md | Modify | Mark each row confirmed or rejected with its D-xx ID; link to the assessment. | §5 |
| SECURITY.md (draft) | Hold | Keep the "if enabled" wording until D8 is decided. Currently disabled (verified). | D-21 |

## B. Existing repository docs (at `6d94d9a`)

| File | Action | Proposed change | Basis |
|---|---|---|---|
| README.md (Exit Codes table, L117-123) | Correct | Document the actual behaviour: DNS/scan errors currently exit 0; flag errors exit 2. These are fixed in PR-9, with the change noted in the migration section. | D-11 |
| README.md (L7, "certificate validation is enforced") | Clarify | Add: "Validation failures currently appear as protocol `False`; use `-ignore-cert` to observe protocol support." Superseded by PR-9 semantics. | D-07 |
| FIPS.md L73-80 | Correct | Replace the "Deprecated Protocols" section with the verbatim SP 800-52r2 §3.1 requirements (government-only vs citizen-facing; Jan 1, 2024 = TLS 1.3 support). Remove "FIPS 140-3 does not permit". Note that Rev. 3 is planned (2026-11-19). | D-19 |
| FIPS.md L54-60 | Clarify | "`-fips` restricts the cipher suites **offered** by this client; it does not enable Go's FIPS 140-3 mode and says nothing about the server's cryptographic module. `FIPSCompliant` means 'negotiated suite is on the SP 800-52r2 list'." | D-17 |
| SECURITY.md L5 | Conflict | It points to private vulnerability reporting, which is disabled. Either enable it (D8) or change the channel. | D-21 |
| SECURITY.md L9 | Review | "All contributions … reviewed by the sole maintainer" — keep only if true once agents author PRs. Add that agent-authored PRs are human-reviewed. | AGENTS.md |

## C. Merge procedure (after approval)

1. Create `phase1/walking-skeleton` from `6d94d9a` in a new worktree.
2. Copy the package docs in under `docs/` (no overwrite of `README.md`, `SECURITY.md` or `FIPS.md`). Apply the Section A edits in one docs-only PR, separate from PR-1.
3. Apply the Section B corrections to existing docs in the same docs PR, or alongside the PR that changes the behaviour (PR-9). Keep the existing files' history.
