# Native evidence contract (draft v1)

Native evidence is authoritative; export CBOM is a projection. Use typed Go structures plus a versioned JSON Schema, with fixtures and migration tests. All timestamps UTC RFC3339; protocol identifiers use IANA numeric IDs plus display strings where available. Normalize names without changing raw evidence. Unknown/unobserved values are absent or explicit state, never zero/false masquerading as observation.

| Entity | Required semantics |
|---|---|
| Run | schema_version, run_id, started_at, completed_at, scanner version/commit, Go/toolchain, OS/arch, crypto mode, capabilities, input/config digests, limits, completeness |
| Target | original input, normalized DNS/IP, port, requested SNI (or none), verification hostname, scope label/owner optional |
| Observation | target ref, concrete IP, timestamp, probe profile/version, offered protocol/groups/ciphers (only if known), outcome, duration, error category, negotiated values and certificate refs |
| Certificate | SHA-256 DER fingerprint, SPKI SHA-256, subject/issuer, serial, validity, SANs, public-key type/size/curve, signature algorithm, basic constraints, key usage, EKU, optionally DER |
| Path | ordered leaf-to-anchor cert refs, trust profile ref/digest, validation time, verifier identity, status, hostname/expiry/signature checks, limitations |
| Finding | rule ID/version, policy digest, target/path/observation refs, status, severity, rationale, effective date, evaluated_at, actionable remediation |

Identity: endpoint key includes normalized host, port and SNI; address-specific instance separate; certificate fingerprint hashes exact DER; key fingerprint hashes DER SPKI, not equivalent to cert identity. Canonical algorithm IDs must distinguish P-256, P-384, secp256k1, X25519, hybrid groups and signature schemes; aliases map explicitly. Prefer deterministic IDs from canonical length-delimited tuples; collision test. Keep run IDs distinct; findings/diffs use stable rule+asset+scope identity independent of run timestamp. Do not infer CA role solely from certificate subject/issuer or self-signed status; path position and constraints matter.

## State model

Probe outcomes: `negotiated`, `rejected` (only positive attributable rejection evidence), `inconclusive` (timeout, EOF, ambiguity, parse failure), `not_tested` (scope/capability restriction). Error categories include DNS, connect, timeout, canceled, TLS alert, parse, capability, limit. A handshake failure is not automatically protocol unsupported. Record partial successes. Cert validation is independent of probe outcome. Path result: valid, invalid, indeterminate. Policy result: pass, fail, unknown, not_applicable; upcoming policy failures also carry lifecycle `announced` versus `effective`, not separate truth states. Recommendations may be advisory findings, not mandatory failures. Aggregate fail if any known relevant path exposure exists under defined rule, unknown if evidence gaps could change otherwise passing result; show path-specific context and alternative paths. A passed specific policy is not a security guarantee.

## Illustrative native JSON (not a schema-valid fixture until schema implemented)

```json
{"schema_version":"1.0.0","run_id":"example-run","observations":[{"id":"obs-1","target_id":"target-1","address":"192.0.2.10","sni":"api.example.test","profile":"tls13-hybrid","outcome":"negotiated","tls_version":"TLS1.3","key_exchange_group":"X25519MLKEM768","presented_certificates":["cert-leaf","cert-intermediate"]}],"findings":[{"rule_id":"CHROME-P256-CA-001","status":"unknown","evidence_refs":["obs-1"],"reason":"Chrome trust profile unavailable"}]}
```

Schema acceptance: reject malformed or unsupported major versions; allow documented additive minor fields; test older inputs and unknown enum handling. Preserve original artifacts rather than mutating on reevaluation. Bound sizes; do not parse private keys. Redact sensitive target metadata explicitly with loss documented. Diff stable identities, report new/resolved/persisting/unknown transitions, distinguish removed or unscanned endpoints from remediation, and flag changes in policy/trust/profile versions. Resolved requires comparable evidence with pass, not absence of finding.

---

> **Reconciliation note (2026-12-04).** The draft above is superseded by the PR-2 specification. Changes: observation states become `observed`, `rejected`, `inconclusive`, `unreachable`, `unsupported_by_scanner`, `not_attempted`; policy outcomes become `pass`, `fail`, `indeterminate`, `not_applicable`, `not_evaluated`; targets are separated from endpoints; common types become protocol-neutral; trust profiles get provenance; two document kinds (evidence and assessment) are introduced. See ADR-012 and the independent review, item 4.
