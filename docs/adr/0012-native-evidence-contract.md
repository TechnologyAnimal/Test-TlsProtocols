# ADR-012 — Native evidence contract and versioning

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal. Specified in `docs/specifications/evidence-model.md`; implemented in `internal/evidence` (PR-2).

## Decision
- Two document kinds share one versioned contract: **evidence** (an immutable run artifact) and **assessment** (policy results and findings that reference an evidence document by SHA-256 digest).
- Go types are authoritative. A JSON Schema (draft 2020-12) is published and kept in sync by tests. Runtime decoding checks the schema version: unknown **major** versions are rejected; unknown fields within a known major are tolerated (and not preserved, so originals must be kept).
- Common types carry no TLS-specific fields. Protocol-specific data lives in typed per-protocol payloads selected by a discriminator.
- Deterministic identities from domain-separated, length-delimited tuples (SHA-256). Certificates and keys are content-addressed by full-DER and SPKI SHA-256.
- Canonical serialization: collections sorted by ID, UTC timestamps, no HTML escaping. The document digest is SHA-256 of the canonical bytes.
- Invariants are documented and enforced by `Validate` and by tests. In particular, missing evidence can never produce `pass`.
