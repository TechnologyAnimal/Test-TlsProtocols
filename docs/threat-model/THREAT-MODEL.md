# Threat model

Status: reconciled 2026-12-04. Rows marked (Phase 0) came from confirmed defects.

Assets: scanner integrity, target inventory, public cert metadata, trust/policy bundles, evidence authenticity, CI credentials, availability of scanned services. Actors: authorized operator, hostile endpoint, malicious input contributor, compromised dependency/update, unauthorized local reader. Trust boundaries: CLI input/files, DNS/network, peer TLS parser, policy/schema files, report consumers, CI/release. Local user controls scope; scanning is not permission to access other assets.

| Threat | Mitigation | Verification |
|---|---|---|
| Unauthorized scan / DNS rebinding | Explicit targets, pin addresses, scope validation, no AIA/redirect/auto expansion | Pinned-IP and scope tests |
| Network DoS / resource exhaustion | Bounded workers/addresses/profiles/deadlines, cancel, cap input/output, no retries default | Stress and leak tests |
| Hostile cert / malformed inputs | Stdlib parsers, size limits, fuzz, safe error handling | Fuzz and regression fixtures |
| False assurance | Explicit uncertainty, capability/trust provenance, no unsupported compliance claim | Negative fixture gate |
| Policy tampering | Pinned bundle hashes/version, schema validation, no executable policy, no auto fetch | Tamper/config tests |
| Sensitive inventory disclosure | Local storage, no telemetry, restrictive file perms where supported, explicit redaction | Network-disabled tests and permission checks |
| Private key or session secret leakage | Never ingest private material or enable key logs; no credentials | Artifact inspection tests |
| Terminal/CSV injection | Escape control characters, spreadsheet formula-safe human CSV, raw JSON separately | Hostile subject/SNI strings |
| Path traversal/symlink overwrite | Explicit output path, atomic safe writes, no overwrite by default | Filesystem abuse tests |
| Supply-chain compromise | Pinned dependencies/actions, least privilege, signed artifacts and provenance | CI review and verify signatures |
| Reverse-DNS steering of dial/SNI (Phase 0, D-03) | Never derive dial address, SNI or verification name from PTR; dial pinned resolved addresses | Dual-stack PTR-trap fixture |
| Exit-code confusion as a CI-gate bypass (Phase 0, D-01, D-11) | Distinct exit codes; missing evidence never passes a gate | Shell exit-code matrix; no-evidence gate tests |
| Scanner crypto-mode false negatives (Phase 0, D-02) | Restricted-mode probes become `unsupported_by_scanner`; mode recorded in run metadata | FIPS-mode fixture |
| Trust-dataset tampering or staleness | Embedded dataset pinned by commit and digest; offline update script; no runtime downloads; profile identity recorded in evidence | Digest test; dataset provenance check |
| Malicious or oversized evidence file input | Size caps; strict schema-version gate; validation before evaluation; fuzzing | Fuzz corpus; oversized-input tests |
| Replay/stale evidence | Timestamp, hashes, scanner/policy/trust versions; warn stale based on explicit context | Diff/reevaluation tests |

Residual risks: active probes may be logged or trigger IDS; no proof of all addresses, all browser paths or all algorithms; network and time may change; Go parser risk remains; local operator may share sensitive inventory; hashes are not authenticity unless signed. Document these in release. No remote remediation or privileged agent in MVP. Reassess threat model before adding discovery providers, distributed agents, central service or automatic updates.
