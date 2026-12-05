# ADR-005 — Trust profiles and the Chrome Root Store reference dataset

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal (approved decision D5, with review refinements)

## Context
The Chrome Root Store at Chromium `e984fd0e` (textproto v45, last changed 2026-11-05) holds 95 `trust_anchors` (3 of them P-256; 44 carry SCT-date and Chrome-version constraints) and 15 trusted intermediates in `additional_certs` marked `tls_trust_anchor` (5 of them P-256). The PR-4b implementation notes correct the earlier count. The 2026-12-03 Chrome announcement (an intended distrust of ECDSA P-256 **CA keys**, "as of March 15, 2027") is not encoded in that data. Most exposure is in P-256 intermediates. CCADB (Mozilla report) lists 367 serverAuth-capable ones.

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

## Implementation notes (PR-4b)
- `chain.ChromeRootStore()` returns the embedded dataset as a `reference_dataset` profile. It is parsed once and returned as a fresh copy. Nothing is downloaded at run time.
- Data: `internal/chain/data/chrome-root-store/`. It holds `root_store.textproto` verbatim, plus the PEM blocks of `root_store.certs` and `additional.certs` (`root_store.pem` and `additional.pem`, without upstream's openssl text dump), Chromium's `LICENSE` and `provenance.json`. A maintainer refreshes it with `tools/chrome-root-store/update.sh <commit>`. Tests check every file against the recorded SHA-256, and `.gitattributes` prevents end-of-line conversion.
- **TLS anchors** are all `trust_anchors` plus the `additional_certs` marked `tls_trust_anchor`. root_store.proto says that field "indicates that this certificate is a trust anchor for TLS connections". These are trusted intermediates, used for intermediate elision: Let's Encrypt R12–R14 and E7–E9; Google Trust Services WR1–WR4, WE1–WE4 and AE1. At v45 that is 95 + 15 = **110 anchors, 8 of them P-256**: 3 roots (Amazon Root CA 3, GlobalSign ECC R4, e-Szigno Root CA 2017) and 5 intermediates (WE1–WE4, AE1). The other 144 `additional_certs` are EUTL (QWAC) only and are not TLS anchors. When an anchor is a trusted intermediate, a constructed path may end there instead of at the root; crypto/x509 reports both paths when both are possible.
- The textproto is read by a strict, bounded reader for the subset Chromium uses (`textproto.go`; fuzzed). Unknown fields, inline `der`, malformed values, references to missing PEMs and version mismatches are all errors, so an upstream format change fails the update's tests rather than being misread.
- `Constraints` metadata (sorted): one entry per constrained anchor, in the form `<cert id> trusted if one of: {…} | {…}`. Upstream `ConstraintSet`s are shown in field order, with `*_sec` values as UTC times. There is also one entry per anchor whose flags are set: `<cert id> enforce_anchor_constraints, enforce_anchor_expiry`. Nothing here is evaluated, and no Chrome version is assumed.
- Profile limitations: `not_a_browser_verifier`; `upstream_constraints_not_evaluated`; `anchor_expiry_and_constraints_always_enforced`. The last one exists because crypto/x509 checks every anchor's validity period and X.509 constraints, while the dataset says Chrome does so only where `enforce_anchor_expiry` or `enforce_anchor_constraints` is set. At v45 no anchor is expired.
- `Source`: URL and commit at the pinned Chromium revision, the retrieval date (UTC) from provenance, the `BSD-3-Clause` licence, and the anchor-set digest (same algorithm as user-provided profiles).
- The March 15, 2027 P-256 announcement is still not in the data. CHROME-P256-CA-001 (PR-5) is a policy fact over constructed paths, not dataset content.
