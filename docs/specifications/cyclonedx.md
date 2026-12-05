# CycloneDX CBOM interoperability

Status: reconciled 2026-12-04 (ADR-003). The target is CycloneDX **1.7** JSON using `github.com/CycloneDX/cyclonedx-go` (pinned). Schemas are pinned at spec tag `1.7.2` (`349314a9`); SHA-256 values are in `internal/evidence/testdata/cyclonedx/1.7.2/SHA256SUMS`. CycloneDX 2.0 is a later, separate projection. PKIC CBOM profiles are pinned to 2.0-dev and call 1.x "legacy".

The CBOM is a lossy projection. Native evidence keeps probe states, coverage, provenance and policy results. Findings never go into the CBOM.

## Mapping
| Native evidence | CycloneDX 1.7 |
|---|---|
| Scanner | `metadata.tools.components[]` (application, name and version) |
| Network endpoint (address:port) observed under a target name and SNI | `services[]` with a stable bom-ref, `name`, `endpoints`. Address and SNI go in namespaced `properties`. |
| TLS observation (negotiated) | `cryptographic-asset`, `assetType: protocol`, `protocolProperties.type: tls`, `version`. `cipherSuites[]` holds `name` and IANA `identifiers`. `relatedCryptographicAssets` holds the negotiated group, certificate and algorithms. Per PKIC, `tlsGroups` means the *supported* set: list only groups observed as accepted, never offered-only. |
| Certificate | `assetType: certificate`, plus component `hashes` = SHA-256 of the **full DER**. `certificateProperties`: `serialNumber`, `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `certificateFormat: X.509`, `certificateFileExtension`. `relatedCryptographicAssets`: `publicKey` → key, `signatureAlgorithm` → algorithm. **`fingerprint` is omitted.** Its 1.7 definition ("excluding its signature") is ambiguous (CycloneDX issue #1031), and Trivy fills it with the full-DER hash. Revisit when upstream clarifies. |
| Public key | `assetType: related-crypto-material`, `type: public-key`, `size`, `fingerprint` = SHA-256 of DER SPKI (key-material fingerprint; distinct from the certificate hash), `relatedCryptographicAssets` → algorithm |
| Algorithm | `assetType: algorithm`. `algorithmFamily` and `ellipticCurve` must come from the registry enums (for example `ECDSA` + `nist/P-256`), plus `primitive` and `parameterSetIdentifier`. Use `oid` where known. |
| Hybrid group | The registry has **no hybrid group identifier**. Emit an algorithm with `primitive: combiner`, `name` = IANA name (`X25519MLKEM768`), and properties for the IANA name and codepoint (`0x11EC`). Dependencies point to the component algorithms (ECDH over `other/Curve25519`, ML-KEM with parameter set `768`). Documented as an extension convention. |

## Rules
- Never emit deprecated 1.7 fields: `curve`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, `cryptoRefArray`, `certificateExtension`.
- Full-DER fingerprints, SPKI fingerprints, observation IDs and bom-refs are kept distinct. bom-refs derive from native IDs and are unique and resolvable.
- Include observed values only. Omit unknown enum values instead of guessing. Never infer NIST quantum security levels or certification.
- Extension properties use the namespace `ttp:` (provisional, tied to the working name) and are documented here. Registered taxonomies come first.
- Separate endpoints must not appear to share a certificate merely because an algorithm matches.

## Acceptance
Validation is offline against the pinned official schemas (bom, spdx, jsf, cryptography-defs), using an independent validator, **plus** semantic tests:
- reference integrity
- hashes equal native fingerprints
- no deprecated fields
- registry identifiers
- negative controls
- determinism on identical inputs (`serialNumber` and timestamp supplied by the caller)

Golden fixtures cover:
- P-256 intermediate with a P-384 leaf
- RSA chain
- hybrid TLS 1.3
- partial evidence
- multiple endpoints sharing a certificate
- alternate chains
- an unknown algorithm
- an empty scan

Optional: a differential check with `cyclonedx-cli` and an import into CBOMkit, with known limitations recorded.

## PR-2 proof (implemented, test-only)

`internal/evidence/cbom_proof_test.go` projects the committed evidence fixture. That fixture contains a P-384 leaf, a P-256 intermediate, a P-384 root that is not presented, and X25519MLKEM768 over TLS 1.3. The projection is a CycloneDX 1.7 document produced with `cyclonedx-go` v0.12.0 and committed as a golden at `internal/evidence/testdata/cyclonedx/proof/complete.cdx-1.7.json`. The production exporter (PR-7) promotes this code.

Conventions settled by the proof:
- **bom-refs** are `bom:` + the native ID (for example `bom:obs:…`, `bom:cert:sha256:…`). They are never a bare fingerprint. Each component also carries `ttp:evidence:id` with the native ID.
- **Services** are one per endpoint that has an observed handshake. `name` is `addr:port`, `endpoints` is `tcp://addr:port` (IPv6 bracketed), and the properties are `ttp:endpoint:address`, `ttp:endpoint:port` and `ttp:target:name` (one per resolving target).
- **Protocols** are projected only for `observed` TLS observations; other states have no CBOM meaning. Each has a cipher suite with its IANA two-byte `identifiers` and `tlsGroups` = the **negotiated** group only. `relatedCryptographicAssets` holds `certificate` (the leaf) and `keyExchange` (the group algorithm). `dependencies` list every presented certificate and the group. Properties: `ttp:tls:profile`, `ttp:tls:server_name`.
- **Algorithms**: `algorithmFamily` and `ellipticCurve` come only from the registry; anything unmapped is omitted, never guessed. RSA signatures map to `RSASSA-PKCS1` / `RSASSA-PSS`. Hybrids carry no family (none is registered). `oid` is emitted except for `alg:ec:*`, whose native OID names the curve and would be ambiguous as an algorithm OID. IANA identity is kept in `ttp:iana:<registry>:name` and `ttp:iana:<registry>:code` (for example `0x11EC`).
- `serialNumber` is a version-8 UUID derived from the run ID, and `metadata.timestamp` is the run completion time, so the projection is deterministic.

Validation, all offline:
- the pinned 1.7.2 schemas, verified against `SHA256SUMS` before use, with the `santhosh-tekuri/jsonschema/v6` validator (independent of the SDK);
- semantic checks: unique and resolvable refs; certificate `hashes` = SHA-256(full DER); no `certificateProperties.fingerprint`; key `fingerprint` = SHA-256(SPKI), distinct from every certificate hash; no deprecated fields; `tlsGroups` equal to the negotiated groups; protocol components only for observed handshakes; no findings;
- registry checks: intermediate key → `ECDSA` + `nist/P-256`; hybrid → `combiner`, IANA name and code, dependencies on ML-KEM-768 and X25519;
- determinism and the golden.

Negative controls, each of which must be detected:
- unregistered curve `P256` (schema);
- an added certificate fingerprint;
- a dangling dependency;
- the deprecated `curve` field;
- an offered-only group in `tlsGroups`;
- a certificate hash replaced by the SPKI hash.

Known limitations, carried to PR-7:
- An anchor that was not presented (the fixture root) appears as a standalone certificate component. Nothing marks it as not-on-the-wire except the absence of a dependency from a protocol.
- The golden covers one scenario. The other fixtures listed under Acceptance (RSA chain, endpoints sharing a certificate, alternate chains, unknown algorithm, empty scan) are PR-7 scope.
- `cyclonedx-cli` differential validation and a CBOMkit import were not run.
