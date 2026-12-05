# Native evidence contract, schema version 1

Status: **implemented in PR-2** (`internal/evidence`, schema `1.0.0`). Decision record: [ADR-012](../adr/0012-native-evidence-contract.md). This document supersedes the Phase 0 draft. The draft is preserved in git history (commit `2c64540`), and its reconciliation is described in [phase0/RECONCILIATION.md](../phase0/RECONCILIATION.md).

Native evidence is the system of record. CycloneDX and every report are projections of it. The Go types in `internal/evidence` are authoritative. The JSON Schemas in [`schema/v1/`](../../schema/v1/) are published for consumers and kept in sync by `TestSchemaInSyncWithTypes`.

## 1. Document kinds

| Kind | Content | Mutability |
|---|---|---|
| `evidence` | What one scan run attempted and observed: run, targets, endpoints, observations, assets, trust profiles, trust paths, relationships | Immutable once written |
| `assessment` | What one policy concluded from one evidence document: results and findings. Refers to the evidence by digest | Re-evaluation writes a new assessment |

Both kinds share the top-level fields `schema_version` and `kind`.

## 2. Versioning and compatibility

- `schema_version` is `MAJOR.MINOR.PATCH`. The current version is `1.0.0`.
- Decoders **reject** an unknown major version (`ErrUnsupportedVersion`) and the wrong `kind` (`ErrWrongKind`).
- Decoders **tolerate** unknown fields within a known major version. They are not preserved: keep the original file if it matters.
- Enum values: an unknown value is an **error** when the document's minor version is at most the supported minor version. It is a **warning** (`unknown_enum_value`) when the document declares a newer minor. Consumers treat an unknown value as not understood and never as a pass.
- Minor version: adds fields, enum values, protocols (payloads) and relationship types. Major version: removes or renames anything, or changes ID derivation, canonical form or the meaning of a value.
- Size limits: `DecodeEvidence` and `DecodeAssessment` take a byte limit (default 64 MiB). A certificate's DER is limited to 64 KiB. Trailing data after the document is rejected.

## 3. Entities (evidence)

| Entity | Purpose | Identity |
|---|---|---|
| Run | Scanner build, OS and arch, crypto operating mode, capabilities, limitations, config digest, completeness, truncations | `run:` + 128 random bits, per run |
| Target | What the operator asked to assess: `dns_name` or `ip_address`, normalized name, original inputs, labels | `tgt:` from (kind, normalized name). Stable across runs |
| Endpoint | A concrete address: transport, canonical IP, port | `ep:` from (transport, address, port). Stable across runs |
| Observation | One attempt: target, endpoint (absent for name resolution), protocol, probe profile, sequence, timestamps, state, reason, limitations, plus **one** typed payload selected by `protocol` | `obs:` from (run, target, endpoint, protocol, profile, sequence). Unique per run |
| Certificate | X.509 facts with the full DER | `cert:sha256:` + SHA-256 of the **full DER** |
| PublicKey | Key algorithm and size | `key:sha256:` + SHA-256 of the **DER SubjectPublicKeyInfo** |
| Algorithm | Canonical algorithm: family, primitive, curve, parameter set, OID, IANA code points, hybrid components | `alg:` + canonical name (§5) |
| TrustProfile | Named, versioned anchor set with provenance (URL, commit, retrieval date, digest, licence), constraints and limitations | `tp:` from (kind, name, source digest). A new dataset gives a new identity |
| TrustPath | One constructed path, leaf to anchor, under one profile and verifier, with checks and status | `path:` from (observation, profile, verifier, certificates) |
| Relationship | Typed edge: `resolves_to` (target → endpoint), `issued_by` (certificate → certificate, signature verified) | (type, from, to), deduplicated |

The model keeps these apart:
- **Requested vs effective vs negotiated** (TLS payload). `requested` is what the probe asked for. `effective` is what the client could actually offer after library and FIPS-mode filtering (absent when unknown). `negotiated` is what the handshake produced. A list that is absent means "unconstrained", not "empty".
- **Presented chain vs constructed path vs affected CA keys vs predicted browser behaviour.** The presented chain is `negotiated.peer_certificates`, in wire order. Constructed paths are `trust_paths`. Affected CA keys are a policy fact in the assessment. Browser behaviour is never predicted.
- **Scanner mode vs module validation vs remote algorithms vs remote compliance.** `run.scanner.crypto_mode` records only the scanner's own `fips140` setting and the module version reported by the runtime. Evidence records remote algorithms as observed. Neither validation nor compliance is asserted anywhere.
- **Capabilities and limitations.** Capabilities record what the scanner could exercise in this run (`available`, `unavailable`, `restricted`). Limitations record what it cannot observe at all, for example `tls.peer_signature_scheme_unobservable`. Absence of a value covered by a limitation is not a negative.

Payloads in version 1: `dns` (name and addresses) and `tls` (requested, effective and negotiated). The negotiated values are version, cipher suite, group, ALPN, HRR, ECH accepted, resumed and the presented chain. New protocols add a payload and a `protocol` value in a minor version. Common types carry no TLS fields.

## 4. States and outcomes

Observation states:

| State | Meaning | Carries |
|---|---|---|
| `observed` | The attempt completed with a protocol result | Negotiated payload; no reason |
| `rejected` | The peer positively and attributably refused **the requested configuration**. It does not mean unsupported in general | Reason (e.g. `tls_alert`) |
| `inconclusive` | The peer was reached but the result is ambiguous (timeout mid-handshake, EOF, unclassified error) | Reason |
| `unreachable` | No protocol exchange (DNS failure, refused, connect timeout) | Reason |
| `unsupported_by_scanner` | This build or mode cannot make the attempt (e.g. SSL 3.0, an algorithm excluded by FIPS mode) | Reason |
| `not_attempted` | In scope but deliberately not made (budget, cancellation, failed prerequisite) | Reason |

Policy outcomes: `pass`, `fail`, `indeterminate` (evidence missing or ambiguous), `not_applicable`, `not_evaluated` (rule not run). `indeterminate`, `not_applicable` and `not_evaluated` require a reason. Findings carry a lifecycle: `announced` (with the announced intended `effective_date`, compared at day granularity) or `effective`. Lifecycle is not a truth value.

## 5. Canonical algorithm vocabulary

Defined in `internal/evidence/algorithms.go`. Distinct algorithms never share an ID, and aliases (`secp256r1`, `prime256v1`, `P-256`) map to one ID. Validation rejects a table ID whose definition differs from the table (`algorithm_definition_mismatch`).

- Certificate key algorithms: `alg:ec:p-256`, `alg:ec:p-384`, `alg:ec:p-521`, `alg:ec:secp256k1`, `alg:rsa`, `alg:ed25519`, `alg:ml-dsa-{44,65,87}`.
- Certificate signature algorithms: `alg:sig:ecdsa-sha{1,256,384,512}`, `alg:sig:rsa-pkcs1-sha{1,256,384,512}`, `alg:sig:rsa-pss-sha{256,384,512}`, `alg:sig:ed25519`, `alg:sig:ml-dsa-{44,65,87}`.
- TLS groups: `alg:kex:secp{256,384,521}r1`, `alg:kex:x25519`, `alg:kex:x448`, `alg:kex:mlkem{512,768,1024}`. Hybrids are `alg:kex:x25519mlkem768` (0x11EC), `alg:kex:secp256r1mlkem768` (0x11EB) and `alg:kex:secp384r1mlkem1024` (0x11ED), with primitive `combiner` and components in construction order. KEM components are `alg:kem:ml-kem-{512,768,1024}`.
- Anything else gets an explicit, non-guessed ID: `alg:key:oid:<oid>`, `alg:ec:oid:<oid>`, `alg:sig:oid:<oid>`, or `alg:kex:iana:0x<code>`, with primitive `unknown` where the table has no definition.

Note: for `alg:ec:*` the `oid` field is the **named-curve** OID.

## 6. Identity derivation

Derived IDs are `prefix` + the first 128 bits (hex) of SHA-256 over `"ttp-evidence-id/v1" 0x00 domain 0x00`, followed by each component as `uvarint(len) bytes`. Length prefixes make the tuple encoding injective, and the domain separates entity kinds. Result and finding subjects are sorted before hashing. Golden IDs are pinned in `id_test.go`. Changing the derivation is a major-version change.

- Stable across runs (diffable): target, endpoint, certificate, key, algorithm, trust profile, result (rule, rule version, subjects) and finding (rule, subjects; independent of rule version).
- Unique per run: run, observation, trust path.

## 7. Canonical serialization and digest

`Canonicalize` sorts these collections by ID: targets, endpoints, observations, certificates, keys, algorithms, trust profiles, trust paths, results and findings. It sorts relationships by (type, from, to), capabilities by ID, and limitations and truncations by code. It sorts and deduplicates set-like string lists (inputs, DNS addresses, limitations, subjects, evidence references) and converts every timestamp to UTC. **Order-significant lists are never sorted:** the presented chain, path certificates, requested and effective preference lists, and hybrid components.

`Marshal` writes canonical JSON with two-space indentation, no HTML escaping and a trailing newline. Required arrays are written as `[]`, never `null`. `Digest` is `sha256:` + hex SHA-256 of the `Marshal` output. An assessment's `evidence.digest` is `Digest` of the evidence it was computed from. A document containing unknown fields re-marshals without them, so its digest is computed over the known content.

## 8. Invariants enforced by `Validate` / `ValidateAssessment`

1. Every derived ID equals its recomputation from content (`id_mismatch`). A certificate ID equals SHA-256 of its DER. Recorded facts (key, serial, validity, signature algorithm) agree with the DER (`fact_mismatch`).
2. IDs are unique (`duplicate_id`), and every reference resolves to an entity of the right kind (`dangling_ref`).
3. Timestamps are present and UTC (`timestamp_not_utc`), and ordered within the run window (`time_order`). Assessment `as_of` and `effective_date` are plain dates.
4. State consistency: only `observed` carries negotiated values. Every other state carries a reason (`required`, `unexpected_field`). The payload matches `protocol`. A DNS observation has no endpoint, and a TLS observation has one.
5. Names are normalized (lowercase DNS without a trailing dot; canonical IP without zone or IPv4-mapped form). Ports are 1–65535.
6. **No pass without evidence:** `pass` and `fail` need at least one observation reference. With the evidence supplied, every referenced observation must be `observed` or `rejected` (`missing_evidence`). One positive reference does not offset a gap.
7. A trust path starts at the presented leaf. A `valid` path has no failed check, and an `invalid` path names one. A `reference_dataset` profile records URL, commit, retrieval date and licence.
8. Findings derive from `fail` or `indeterminate` results of the same rule. An `announced` finding records its announced date.
9. A `complete` run has no truncations.

Issues carry a severity, a JSON-pointer-like path and a stable code. `Err(issues)` returns a `*ValidationError` for error-level issues. `Builder.Build` canonicalizes and validates, and fails on any error.

## 9. Well-known codes (extensible; format `^[a-z][a-z0-9_.-]*$`)

- Reasons: `dns_nxdomain`, `dns_failure`, `connect_refused`, `connect_timeout`, `network_unreachable`, `timeout`, `eof`, `tls_alert`, `scanner_unsupported`, `fips_mode_excluded`, `budget_exhausted`, `canceled`, `prerequisite_failed`, `evidence_unavailable`, `evidence_inconclusive`.
- Reasons added by the probe (PR-3): `connect_failed` (another dial error; unreachable), `connection_reset`, `tls_record_error` (the reply is not TLS), `capture_trust_error`, `handshake_error` (unclassified; inconclusive).
- Truncation codes: `address_cap`, `budget_exhausted`, `canceled`.
- Result reasons added by the policy (PR-5): `evidence_unavailable` (no observed handshake, or no TLS attempt for the target), `evidence_inconclusive`, `profile_not_run`, `scanner_could_not_test`, `not_attempted`, `algorithm_unknown`, `no_expected_identity`, `certificate_unparseable`, `no_trust_profile`, `trust_paths_absent`, `path_incomplete`, `chrome_profile_absent`, `no_dataset_path` (`not_applicable`), `expires_within_window` (on a `fail`).
- Limitations: `tls.peer_signature_scheme_unobservable`, `tls.effective_offer_partial` (PR-3), `not_a_browser_verifier`, `revocation_not_checked`, `path_not_constructed` (PR-4a); trust-profile limitations `upstream_constraints_not_evaluated`, `anchor_expiry_and_constraints_always_enforced` (PR-4b, Chrome Root Store).
- Path checks (PR-4a): `signature`, `validity`, `constraints`, `hostname`, `anchor`, `verification`.
- Capabilities (PR-3): `tls.version.ssl3.0`, `tls.version.tls1.0` … `tls.version.tls1.3`, `tls.session_resumption` (restricted: disabled by design).

The probe (PR-3) and policy (PR-5) work adds codes to this list as it introduces them.

## 10. Fixtures and tests

Committed fixtures, generated deliberately with `go test ./internal/evidence -run TestGenerateFixtures -update`, because Go's key generation is not reproducible from a seed:

- `testdata/evidence/v1/complete.json`: every observation state; hybrid TLS 1.3 with X25519MLKEM768; a P-384 leaf under a **P-256 intermediate** under a P-384 root that is **not presented**; a user-provided profile with a valid path; a provenance-complete reference-dataset profile; IPv4 and IPv6 endpoints; normalized and merged inputs; a partial run with a truncation.
- `testdata/evidence/v1/minimal.json`: an empty, complete run.
- `testdata/assessment/v1/all-outcomes.json`: every outcome, plus an announced finding dated 2027-03-15 and an effective finding.

Tests cover:
- round-trip byte equality;
- determinism under reordering and time-zone changes;
- builder dedup and conflicts;
- one mutation per invariant;
- the no-pass-without-evidence matrix;
- version, kind, trailing-data and size handling;
- schema validation of fixtures, with negative controls;
- schema and type sync;
- golden IDs and tuple injectivity;
- fuzzing of the decoders and ID derivation;
- the CycloneDX 1.7 proof ([cyclonedx.md](cyclonedx.md)).

## 11. Deferred (not in schema 1.0)

- Redaction of target metadata.
- `diff` semantics (PR-8): the identities support them, but the transitions are not specified here.
- Observation of the TLS peer signature scheme (unobservable through `crypto/tls`).
- Per-probe durations beyond the timestamps.
- Evaluation of reference-dataset constraints.
