# ADR-012 — Native evidence contract and versioning

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal. Specified in `docs/specifications/evidence-model.md`; implemented in `internal/evidence` (PR-2).

## Decision
- Two document kinds share one versioned contract: **evidence** (an immutable run artifact) and **assessment** (policy results and findings that reference an evidence document by SHA-256 digest).
- Go types are authoritative. A JSON Schema (draft 2020-12) is published and kept in sync by tests. Runtime decoding checks the schema version: unknown **major** versions are rejected; unknown fields within a known major are tolerated (and not preserved, so originals must be kept).
- Common types carry no TLS-specific fields. Protocol-specific data lives in typed per-protocol payloads selected by a discriminator.
- Deterministic identities from domain-separated, length-delimited tuples (SHA-256). Certificates and keys are content-addressed by full-DER and SPKI SHA-256.
- Canonical serialization: collections sorted by ID, UTC timestamps, no HTML escaping. The document digest is SHA-256 of the canonical bytes.
- Invariants are documented and enforced by `Validate` and by tests. In particular, missing evidence can never produce `pass`.

## Implementation notes (PR-2, 2026-12-04)
These are concrete choices within the decision above. The specification is [evidence-model.md](../specifications/evidence-model.md).
- Derived IDs use 128-bit truncated SHA-256 (`prefix` + 32 hex). Certificates and keys keep the full 256 bits. The derivation is pinned by golden tests, and changing it requires a major version.
- The canonical form is indented (two spaces) with a trailing newline, so fixtures diff cleanly. The digest covers those exact bytes.
- Unknown enum values are errors within the supported minor version and warnings in a newer minor version.
- The algorithm vocabulary is a closed table. Unknown algorithms get explicit OID or IANA-code IDs rather than guesses.
- `pass` and `fail` require observation references, and those observations must all be `observed` or `rejected`.
- The JSON Schemas live at `schema/v1/{evidence,assessment}.schema.json` and do not set `additionalProperties: false`, so unknown fields are tolerated.

## Decision (2026-12-04): the ID domain tag is frozen

`ttp-evidence-id/v1` is an opaque domain-separation constant. It does not change if the product is renamed. A new tag is introduced only with a new ID derivation (a new major schema version). The user-visible CBOM property prefix (`ttp:`) is separate and follows the product name.
