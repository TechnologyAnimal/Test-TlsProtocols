# ADR-007 — Authorized explicit targets; offline defaults; never derive targets from PTR

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal

## Decision
Scan only explicitly supplied targets: no CIDR or subdomain expansion, no redirects, no AIA, CT or revocation fetching. **Never derive the dial address, SNI or verification name from reverse DNS** (Phase 0 D-03). Resolve each name once per run, record the addresses as evidence and dial pinned addresses. `evaluate`, `export`, `diff` and `version` perform no network I/O. No telemetry.
