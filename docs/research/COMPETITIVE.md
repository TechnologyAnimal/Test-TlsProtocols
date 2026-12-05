# Competitive and adjacent tooling

Verified from public pages on 2026-12-04 unless marked [U] (unverified) or [I] (inference). This is not an identical-fixture comparison; that is a Phase 3 spike. **No first-or-only claims.**

| Tool | Licence / language | Scans | CBOM | Live TLS | Hybrid groups | Chain / CA keys | Policy |
|---|---|---|---|---|---|---|---|
| Trivy `--scanners crypto` (experimental, `trivy image` only) | Apache-2.0 / Go | Certificate and key files in container images | CycloneDX (1.7 per code comments) via cyclonedx-go: certificate, related-crypto-material, algorithm; **no protocol assets**. Fills `certificateProperties.fingerprint` with the full-DER SHA-256 (cites CycloneDX #1031). | No | — | File-level only | 5 built-in checks (SHA-1, RSA<2048, EC<112, expired, small EC key), not exported in the CBOM. "Inventories everything it finds and classifies nothing." |
| Syft (issue #5190, open, 2026-08-17; PR #5191 open) | Apache-2.0 / Go | Proposed opt-in X.509 file cataloger | Proposed, 1.6+ | Explicitly out of scope | — | — | — |
| pqc-inventory | AGPL-3.0 / Python (sslyze, nassl, OpenSSL ≥ 3.5) | Live TLS and SSH, CIDR sweeps | CycloneDX 1.6, with service, protocol, algorithm and certificate assets | Yes | Yes: offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 one at a time | Leaf key only | Grades and priorities per NIST IR 8547 (draft); `--fail-on` |
| PQBlocks cbom-scanner | Apache-2.0 / Python | Source (regex/AST) + one TLS handshake | CycloneDX 1.6 (schema-validated) | Yes, cipher suite only; "certificate is **not** inspected"; key sizes guessed | Not stated | No | Readiness grade, SARIF |
| TrustAtlas | GPL-3.0 / Java (local MVP) | TLS endpoints (chain capture), Kubernetes TLS secrets, CIDR allowlist | Own deterministic JSON (not CycloneDX) | Yes | Not stated | Chain captured; CA key analysis not stated | Governance policies, campaigns |
| SSLyze 7.0.0 (2026-11-29) | AGPL-3.0 / Python | Live TLS | No (0 code hits) | Yes | `--supported_groups` enumerates hybrid/PQ groups | Yes [U, depth] | Mozilla config checks [U] |
| testssl.sh 3.2.5 | GPL-2.0 / bash + OpenSSL | Live TLS | No | Yes | X25519MLKEM768 (3.3dev: LibreSSL) | Yes [U, depth] | Ratings |
| tlsx 1.5.0 | MIT / Go | Live TLS at scale | No | Yes | X25519MLKEM768 in code | [U] | — |
| pqcutils (pqcscan) 0.8.0 | BSD-2 / Rust [U] | TLS and SSH PQC support | No | Yes | Yes | [U] | — |
| KeyCensus ([repo](https://github.com/FlavioImbertDomingos/keycensus); solo project, created 2026-09-02, v0.21.0 2026-11-20) | Apache-2.0 / Python | Live TLS (incl. StartTLS), CIDR sweeps, key and cert files, code, PKCS#11 HSM, Vault, cloud KMS, AD CS, Kubernetes, CT; several collectors "mock-tested only" | CycloneDX 1.6/1.7, findings as `vulnerabilities`, schema-validated in CI | Yes | Yes: classical vs hybrid for TLS 1.3 and SSH | Links certificates to issuers; no CA key-algorithm or Chrome P-256 analysis documented | PCI DSS 4.0, SP 800-57/131A, **IR 8547 and EO 14412**; YAML thresholds; **baseline diff** with CI gates |
| CipherFlag ([repo](https://github.com/net4n6-dev/cipherflag), [site](https://cipherflag.com); created 2026-03-31, v2.3.1 2026-09-29) | Open core: CE Apache-2.0 / Go; EE commercial | Passive (Zeek, PCAP; certificates only up to TLS 1.2), files, SSH keys, trust stores, libraries, configs, code, CT; active scanning EE only | CycloneDX 1.6, signed export and import | No in CE | "Hybrid" algorithm status; TLS group detection not documented | Chain and CA blast-radius graphs; no CA key-algorithm or P-256 analysis | SP 800-131A, CNSA 2.0, FIPS 140-3, NIS2 grading; migration prioritisation EE only [U] |
| CBOMkit, cbomkit-theia, sonar-cryptography | Apache-2.0 | Source code, containers, filesystems | CycloneDX 1.6 | No | — | Files only | CBOMkit 2.3.0: external compliance service |
| PKIC tooling registry (41 entries, updated 2026-11-13) | various | — | Many claim CycloneDX 1.6 or 1.7: cdxgen (1.7 default), CBOM-Lens (includes network ports), QVision, open-quantum-secure, cryptarch, AC Scanner, among others | Several claim network scanning [U] | [U] | [U] | Several "PQC readiness" analyzers |

## Observations
1. **CBOM output and hybrid-group detection are table stakes**, not differentiators. As of 2026-12-04, so are IR 8547 timelines and baseline diffs (KeyCensus has both).
2. In the sources reviewed (re-checked 2026-12-04, including KeyCensus and CipherFlag), **no tool documents chain-level Chrome P-256 CA exposure** or separates presented chains, constructed trust paths and predicted browser behaviour [I; absence of evidence]. This is a timely but perishable advantage.
3. A Go-native, single-binary, permissively licensed (Apache-2.0) TLS evidence tool with explicit observation states, offline re-evaluation and comparable-coverage diff has **few direct equivalents** among the tools reviewed [I]. The strongest live-TLS peers are AGPL Python (SSLyze, pqc-inventory) or GPL (testssl.sh).
4. Interoperability work to track:
   - PKIC CBOM profiles (CycloneDX 2.0-dev);
   - Trivy's use of `fingerprint` (full DER) versus our omission;
   - CycloneDX #1031;
   - whether CBOMkit and other consumers accept our protocol and service modelling (to test).

## Where we compete
In order: correctness (no false green), evidence quality and provenance, standards interoperability, versioned policy with honest `indeterminate`, remediation verification, portability, and operational simplicity.
