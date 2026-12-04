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
