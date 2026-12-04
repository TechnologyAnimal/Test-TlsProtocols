# ADR-011 — New code in `internal/` packages

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal

## Decision
New packages live under `internal/`: `evidence`, `probe`, `chain`, `policy`, `cbom`. CLI rendering stays in `cmd/test-tls-protocols`. v0.1 adds no new public Go API; a public API must be earned by demonstrated library demand. `pkg/scanner` is deprecated (ADR-001).
