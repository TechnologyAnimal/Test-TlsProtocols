# ADR-005 — Trust profiles and the Chrome Root Store reference dataset

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal (approved decision D5, with review refinements)

## Context
The Chrome Root Store at Chromium `e984fd0e` (textproto v45, last changed 2026-11-05) holds 95 anchors, 3 of them P-256, each already carrying SCT and version constraints. The 2026-12-03 Chrome announcement (an intended distrust of ECDSA P-256 **CA keys**, "as of March 15, 2027") is not encoded in that data. Most exposure is in P-256 intermediates. CCADB (Mozilla report) lists 367 serverAuth-capable ones.

## Decision
- A **trust profile** is a named, versioned set of anchors with provenance: source URL, upstream commit or version, retrieval date, SHA-256 digest of the inputs, licence, anchor count, recorded constraints and known limitations. Kinds: `reference_dataset` (Chrome Root Store), `system` (OS store, labelled as non-Chrome) and `user_provided` (PEM bundle supplied by the operator).
- The Chrome Root Store is embedded as a **reference dataset**, **not** an implementation of Chrome's verifier. Upstream constraints are preserved as metadata and not evaluated in v0.1.
- Updates come only from a reproducible, offline-verifiable script that records commit, date and digests. **Runtime scans never download trust material.**
- Evidence keeps four concepts separate: the **presented chain** (as sent), **constructed trust paths** (per trust profile and verifier), **observed affected CA keys** (a policy fact), and **predicted browser behaviour** (not asserted; at most "exposure, verdict unknown").
- March 15, 2027 is the **announced intended** effective date. Evaluation compares at date granularity; no time of day, Chrome version or platform behaviour is invented.
- BSD-3-Clause attribution for the Chromium data goes in a NOTICE file when the dataset lands (PR-4).

## Alternatives
Ambient OS roots only (inaccurate for Chrome); a live fetch at runtime (non-reproducible, a supply-chain risk); emulating Chrome's verifier (infeasible: CT, CRLSet, AIA, enterprise policy and constraints).

## Validation
Fixtures: a P-256 intermediate under a P-384 root; a P-256 root not sent on the wire; cross-signed affected and unaffected paths; a missing intermediate gives indeterminate; a user-provided store.

## Implementation notes (PR-4a)
- `internal/chain`: `UserProvided(name, pem)`, `ParsePEM`, `AnchorDigest`, `AddTrustPaths(evidence, profiles)`. Profiles are added to a copy of the evidence (`evidence.BuilderFrom`); the input is not modified.
- The anchor digest is SHA-256 over the sorted, newline-joined certificate IDs. It does not depend on file order, PEM formatting or duplicates.
- One trust path per distinct chain that `x509.Verify` returns, sorted for determinism. Server-auth EKU is required. The validation time is the observation's completion time. Checks: `signature`, `validity`, `constraints` (X.509 only; root-program constraints not evaluated) and `hostname` against the requested SNI (`not_checked` without one; a mismatch makes the path `invalid`).
- Without a chain: unknown authority → `indeterminate` with check `anchor` failed (intermediates are never fetched); expired → `invalid` (`validity`); other certificate errors → `invalid` (`constraints` or `signature`); anything else → `indeterminate`. These paths record only the leaf and carry `path_not_constructed`.
- Every path carries `not_a_browser_verifier` and `revocation_not_checked`. `issued_by` relationships are added only for adjacent certificates whose signature crypto/x509 verified.
- There is no `system` profile in v0.1 (see the STATUS decision log). The Chrome Root Store dataset is PR-4b.
