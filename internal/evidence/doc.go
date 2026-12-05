// Package evidence defines the native evidence contract (ADR-012): the typed,
// versioned, protocol-neutral record of what a scan observed, and the separate
// assessment record of what a policy concluded from it.
//
// The specification is docs/specifications/evidence-model.md. The JSON Schemas
// in schema/v1 are kept in sync with these types by tests.
//
// Invariants (enforced by Validate and tested):
//
//  1. Identity. Every entity ID is derived from its identifying content (see
//     id.go) and Validate recomputes it. Certificates are addressed by the
//     SHA-256 of their full DER encoding and keys by the SHA-256 of their DER
//     SubjectPublicKeyInfo. These are different identities and never alias.
//  2. Stability. Target, endpoint, asset, trust-profile, result and finding IDs
//     do not depend on the run, so they can be compared across runs. Observation
//     and trust-path IDs include the run ID, so they are unique per run.
//  3. Immutability. An observation records one attempt with its own timestamps.
//     Re-evaluation produces a new assessment; it never edits evidence.
//  4. Explicit state. An observation is in exactly one ObservationState. Only
//     `observed` carries a negotiated result. Every other state carries a
//     reason. Absent data means "not observed", never false or zero.
//  5. Rejection is specific. `rejected` means positive, attributable refusal of
//     the requested configuration on that endpoint, not universal
//     unsupportedness.
//  6. No pass without evidence. `pass` and `fail` require at least one
//     referenced observation, and every referenced observation must be in state
//     `observed` or `rejected`. Gaps make a result `indeterminate`.
//  7. Determinism. Canonicalize sorts every set-like collection and normalizes
//     timestamps to UTC. Marshal output is byte-stable, and Digest is the
//     SHA-256 of that output. Order-significant lists (presented chains, path
//     certificates, requested preference lists) keep their order.
//  8. Compatibility. Decoders reject an unknown major version and tolerate
//     unknown fields. Unknown enum values are errors within the supported minor
//     version and warnings in a newer minor version.
//  9. Separation. The scanner's cryptographic operating mode, module
//     validation, observed remote algorithms and remote compliance are separate
//     facts. This package records only the first and third. It never asserts
//     validation or compliance.
//
// This package imports no CycloneDX types. The CycloneDX projection lives
// elsewhere (internal/cbom, PR-7) and is proven by tests in this package.
package evidence
