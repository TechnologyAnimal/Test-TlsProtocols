# ADR-006 — Separate scanner crypto mode, module validation, remote observation and compliance

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal

## Context
Go FIPS mode (`GOFIPS140` / `GODEBUG=fips140`) restricts the **scanner's** TLS client: TLS 1.2/1.3 only, approved groups, and no peer certificates with RSA < 2048 or non-NIST curves. Observations made in that mode cannot establish server rejection (Phase 0 D-02). Module v1.0.0 has CMVP #5247. Module v1.26.0 (CMVP #5581) is documented as available from Go 1.27.5 and 1.26.12, but neither was released as of 2026-12-04 (latest stable: 1.27.4, 1.26.11).

## Decision
Four distinct concepts that are never conflated in evidence, output or docs:
1. **Scanner operating mode.** `crypto/fips140.Enabled()` and the module version are recorded in run metadata as observed facts.
2. **Module validation.** CMVP status of the scanner's module is documentation, not runtime output.
3. **Observed remote algorithms.** Facts about what the peer negotiated or presented.
4. **Remote compliance.** Never asserted. At most, a rule-specific outcome such as "negotiated suite is on the SP 800-52r2 list".

v0.1 ships the general-purpose build only. A restricted build or profile is v0.2, and every probe it cannot perform is reported as `unsupported_by_scanner`. FIPS packaging must not delay the MVP. New outputs do not use the word "compliant".

## TLS observation limits
No `go:linkname`, no reflection into unexported TLS state, no TLS fork. The peer's CertificateVerify signature scheme is not observable through `crypto/tls`; it is recorded as a limitation and never inferred from the certificate signature algorithm. Error classification may use only documented types and stable message forms, through one narrow, tested adapter that falls back to `inconclusive`.
