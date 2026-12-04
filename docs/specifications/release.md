# Release acceptance criteria

All items need actual evidence in PR or CI. Phase 0 documents are not release evidence. A release or tag requires explicit maintainer approval.

- [ ] Base SHA pinned; baseline and known limitations documented; ADRs accepted.
- [ ] Mandatory fixtures pass, including false-pass and partial-coverage cases. No unresolved critical or high correctness or security defects. Legacy D-01..D-03 are fixed.
- [ ] Same-handshake evidence; pinned IP and SNI; no PTR use; explicit trust-profile provenance; no unsupported compliance claims.
- [ ] Chrome policy source and applicability re-verified immediately before release; rule and tests versioned.
- [ ] Chrome Root Store dataset pinned (commit, date, digest, licence) and reproducible with the update script.
- [ ] CycloneDX 1.7 outputs pass independent validation against the pinned schemas plus semantic tests. Unknowns are preserved in native evidence.
- [ ] Offline `evaluate`, `export` and `diff` pass network-disabled tests. Exit codes are documented and tested.
- [ ] `gofmt`, `go vet`, `go test`, `-race`, pinned golangci-lint v2, `govulncheck`, bounded fuzzing. All failures triaged; no silent skips.
- [ ] Built with the **latest patched Go 1.27.x** at release time (ADR-010).
- [ ] CI runs on development branches and PRs with least-privilege permissions and SHA-pinned actions. No secrets for untrusted PRs. No publishing on PR.
- [ ] Cross-platform builds (Linux, macOS, Windows × amd64, arm64), distinguishing build-only from runtime-tested. Container is non-root, minimal and pinned by digest.
- [ ] Signed and checksummed artifacts; an SBOM for the scanner (distinct from target CBOMs); build provenance and verification instructions.
- [ ] Docs cover: install, examples, schemas, policy sources, limitations, migration from legacy semantics, FIPS mode (without claims), authorized use, vulnerability disclosure, and the reproducible lab.
- [x] **GitHub private vulnerability reporting enabled** (maintainer action, done 2026-12-04) before SECURITY.md points to it.
- [ ] Independent reviewer sign-off (correctness, security, UX, maintainability). Open low-risk issues recorded.
