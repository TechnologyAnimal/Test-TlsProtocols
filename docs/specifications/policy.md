# Policy and findings contract

Status: reconciled 2026-12-04 (ADR-004, ADR-005, ADR-006).

Evaluation is a pure function of: an evidence document + a rule set (typed Go, versioned metadata) + a context (explicit as-of date, selected trust profiles). It produces an **assessment** document that references the evidence by digest. It performs no network access, scripting or remote code execution. Each rule has:
- a stable ID and semver
- a source URL and source date
- a lifecycle (`announced` or `effective`) and an effective date where applicable
- applicability and the evidence it requires
- severity, rationale, remediation and tests

Outcomes: `pass`, `fail`, `indeterminate` (relevant evidence is missing or ambiguous), `not_applicable`, and `not_evaluated` (the rule was not run; the reason is recorded). **Missing evidence never yields `pass`.** Severity is orthogonal to outcome. Findings are derived from results with outcome `fail` or `indeterminate` and carry remediation.

## MVP rules
| ID | Predicate | Outcome behaviour |
|---|---|---|
| CHROME-P256-CA-001 | Any CA certificate key (including the anchor) in a constructed path to the Chrome Root Store reference dataset is ECDSA P-256 | `fail` (lifecycle `announced`) for an affected path; `pass` only when every constructed path for the observation is complete and unaffected; `indeterminate` when a path is incomplete (missing intermediate, unknown anchor); `not_applicable` when no path reaches the dataset **and** completeness is established. Each path is reported separately, and an affected candidate means exposure, **not** a predicted Chrome failure. |
| CHROME-P256-LEAF-002 | Leaf key is ECDSA P-256 | Advisory: Chrome "strongly encourage[s]" migration. No distrust is claimed. |
| PQC-KEX-001 | The negotiated group is a standardized hybrid (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) or ML-KEM | `pass` when observed in the tested profile. A classical negotiation is reported as classical and does not prove the server lacks hybrid support. `indeterminate` when the probe was inconclusive. |
| TLS-LEGACY-001 | TLS 1.0 or 1.1 negotiated | `fail` when observed. `indeterminate` or `not_evaluated` when the scanner could not test (for example in a restricted mode). |
| CERT-EXPIRY-001 | Leaf validity at the as-of date | `fail` when expired or not yet valid; configurable warning window |
| CERT-NAME-001 | Expected identity verified | `fail` on a confirmed mismatch; `not_evaluated` when there is no expected identity |
| CERT-TRUST-001 | A valid path exists under a **named** trust profile | Profile-specific outcome. Never general "browser trust". |
| TLS13-SUPPORT-001 | The endpoint completed a TLS 1.3 handshake (OMB M-26-15: TLS 1.3 support by 2030-01-02) | Lifecycle `announced`, effective 2030-01-02. `pass` when a TLS 1.3 handshake was `observed`. `fail` only when a TLS 1.3-only profile was `rejected` with a specific, attributable protocol-version alert. `indeterminate` when that profile was inconclusive, unreachable or blocked by the scanner (for example FIPS-only mode); `not_evaluated` when it was not attempted. |
| IR8547-ALG-001 | The observed key establishment and the certificate-chain keys and signatures use quantum-vulnerable algorithms (NIST IR 8547 Tables 2 and 4) | Lifecycle `announced`, effective 2031-01-01 ("deprecated after 2030"). The result also records the disallowance date, 2036-01-01 ("disallowed after 2035"). One result per observation and asset class: key establishment (negotiated group) and authentication (each presented certificate's key and signature algorithm). A hybrid or pure ML-KEM group → `pass` for key establishment; a classical group (ECDHE including X25519, finite-field DHE, RSA key transport) → `fail`. RSA, ECDSA or EdDSA in the chain → `fail` for authentication; ML-DSA throughout → `pass`. An unknown algorithm → `indeterminate`. Parameters below the IR 8547 thresholds (under 112 bits; EdDSA under 128) are reported as `fail` with the rationale "below current minimums", not with the IR 8547 dates. |

PQC authentication was inventory data only until 2026-12-04. It is now evaluated by IR8547-ALG-001, but only as a transition timeline: there is no Chrome-style distrust claim.

**Applicability.** TLS13-SUPPORT-001 and IR8547-ALG-001 cite US federal sources. The federal deadlines bind agencies, and some apply only to high-value assets and high-impact systems (EO 14412: PQC key establishment by 2030-12-31, PQC signatures by 2031-12-31). The tool cannot know whether a target is in scope. Results therefore state "readiness against the cited source", never "compliance", and the rationale names the source and its scope. Both rules are evaluated only when the user selects them (advisory by default; see Exit aggregation).

## Chrome source facts (verified 2026-12-04)
- Announcement: https://blog.google/security/keeping-https-connections-safe-in-chrome/ (2026-12-03). The quote is "As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256". It also says sites whose certificates "chain to an ECDSA P-256 CA" will see an interstitial.
- The announcement does not specify time of day, Chrome version, platforms, enterprise or local roots, or alternate-path handling. **None of these is invented.** The effective date is compared at date granularity and labelled "announced intended date".
- The Chrome Root Store (Chromium `e984fd0e`, v45) does not encode this rule. Its 3 P-256 roots carry separate SCT cut-offs (2026-09-30; 2027-09-14) for Chrome ≥ 153.0.8010.0. These are recorded as informational metadata and not evaluated in v0.1.
- Re-verify immediately before each release.

## Federal source facts (verified 2026-12-04)
- NIST IR 8547 final (October 2026), Tables 2 and 4: ECDSA, RSA, finite-field DH/MQV and EC DH/MQV at ≥ 112 bits of classical security, and EdDSA at ≥ 128 bits, are "Deprecated after 2030, Disallowed after 2035". The text adds that NIST "will deprecate all quantum-vulnerable cryptography after 2030". X25519 is classified as quantum-vulnerable elliptic-curve key establishment under that statement; this is a quantum-vulnerability classification, not a FIPS-approval statement.
- OMB M-26-15 (2026-06-24): TLS 1.3 support by January 2, 2030.
- Sources and verification status: [research/US-FEDERAL-PQC.md](../research/US-FEDERAL-PQC.md). Re-verify immediately before each release.

## Remediation text
Coordinate with the CA or hosting provider to obtain a chain whose CA keys are not P-256; Chrome suggests a "CNSA 1.0 compliant" CA. Deploy it across every ingress, address and SNI, then re-scan under comparable trust inputs. Do not describe P-384 or RSA as quantum-safe. Do not assume auto-renewal has fixed the path.

## Exit aggregation
Advisory results don't gate unless selected. `indeterminate` is never `pass` and is reported even when gating is off. A semantic change to a rule requires a version bump, a migration note and regression fixtures. Federal packs (SP 800-52r2 / r3 is planned; CNSA) come later. No FIPS, FedRAMP or IL5 attestation.
