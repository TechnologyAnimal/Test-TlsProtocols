# ADR-010 — Go 1.27 minimum; latest patched toolchain

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal (approved decision D3)

## Context
Verified 2026-12-04: latest stable go1.27.4 (2026-11-10). go1.27.2 and go1.27.3 carried crypto/tls and crypto/x509 security fixes, and go1.27.4 carried security fixes to cgo, the go command, the compiler, the linker and net/http. go1.27.5 is not released. Go 1.27 adds MLKEM1024, ML-DSA (crypto/x509, crypto/tls TLS 1.3 signature schemes) and `Certificate.RawSignatureAlgorithm`. Go supports a release until two newer major releases exist, so Go 1.26 is expected to leave support when 1.28 ships (inference from policy).

## Decision
`go.mod`: `go 1.27.0` (minimum language and stdlib) and `toolchain go1.27.4` (the latest patched release, updated as patches ship). CI installs `1.27.x` with `check-latest` so it always builds with the newest patch. Releases must be built with the newest patch available at release time.

## Revisit trigger
Each Go minor or patch release; Go 1.28.
