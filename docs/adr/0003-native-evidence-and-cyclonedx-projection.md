# ADR-003 — Native evidence is authoritative; CycloneDX is a projection via cyclonedx-go

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal (approved decision D4)

## Context
CBOM generation is widespread: Trivy (1.7, images), pqc-inventory (1.6, TLS), PQBlocks (1.6), and 41 tools in the PKIC registry. It is not a differentiator, but interoperability is required. `cyclonedx-go` v0.12.0 emitted a 1.7 document that validated against the official 1.7.2 schema in Phase 0, and it has no non-stdlib runtime dependencies (Apache-2.0). PKIC profiles target CycloneDX 2.0-dev, with ratification expected December 2026.

## Decision
- Native evidence JSON (ADR-012) is the system of record. CBOM is a lossy, versioned projection.
- Use `github.com/CycloneDX/cyclonedx-go`, pinned in `go.mod`. CycloneDX 1.7 is the MVP output. Plan 2.0 as an additional projection after ratification; never relabel versions.
- The evidence model does not import CycloneDX types. The mapping lives in one package (`internal/cbom`, PR-7). PR-2 only proves the projection in tests.
- Mapping rules: `docs/specifications/cyclonedx.md`. Never emit deprecated 1.7 fields. Keep full-DER SHA-256 in component `hashes`. **Omit `certificateProperties.fingerprint`**: its 1.7 definition ("excluding its signature") is ambiguous (CycloneDX issue #1031), and Trivy uses it for the full-DER hash. Revisit when upstream clarifies. Hybrid groups keep their IANA name and codepoint.
- Validate against pinned official schemas by SHA-256, offline, plus semantic tests. Schema validity alone is insufficient.

## Alternatives
A hand-rolled exporter duplicates a maintained SDK. CBOM-only output loses probe states, coverage and policy semantics.

## Revisit trigger
CycloneDX 2.0 ratification; resolution of the fingerprint semantics.

## Implementation notes (PR-2, 2026-12-04)
- `cyclonedx-go` v0.12.0 and `santhosh-tekuri/jsonschema/v6` v6.0.2 are pinned in `go.mod`. Both are currently imported only by tests, so the shipped binary still links only the standard library (verified with `go version -m`).
- bom-refs are `bom:` + the native ID, and the native ID is repeated in the `ttp:evidence:id` property. Neither is ever a bare fingerprint.
- The proof, its conventions, controls and known limitations are recorded in [cyclonedx.md](../specifications/cyclonedx.md#pr-2-proof-implemented-test-only).
