# Research register

Each fact carries its verification date. Re-verify facts marked ⟳ before each release.

## Standards and platform (verified 2026-12-04)
| Source | Version / date | Facts used |
|---|---|---|
| ⟳ [Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/) | 2026-12-03 | "As of March 15, 2027, Chrome intends to stop trusting … CA keys using ECDSA P-256". Interstitial for chains to a P-256 CA. Leaf migration "strongly encourage[d]". X25519MLKEM768 recommended. MTC support planned. No time, version, platform or alternate-path detail. |
| ⟳ Chrome Root Store, Chromium `net/data/ssl/chrome_root_store/` | main `e984fd0e`; textproto v45, last change `772326f1` (2026-11-05); BSD-3-Clause | 95 anchors (3 P-256). Constraints recorded in the data. See `docs/phase0/evidence/chrome-root-store/`. |
| CCADB Mozilla intermediates report (PEM CSV) | fetched 2026-12-04 | 367 unexpired serverAuth-capable P-256 intermediates. Licence of the data not verified. |
| [Go release history](https://go.dev/doc/devel/release), [dl JSON](https://go.dev/dl/?mode=json) | 2026-12-04 | Latest stable go1.27.4 (2026-11-10) and go1.26.11. **go1.27.5 is not released.** |
| [Go 1.27 release notes](https://go.dev/doc/go1.27) | — | MLKEM1024; ML-DSA in x509 and TLS 1.3; `Certificate.RawSignatureAlgorithm`; `Config.Rand` deprecated (use `testing/cryptotest.SetGlobalRandom`); removed GODEBUGs `tls10server`, `tlsrsakex`, `tls3des`. |
| ⟳ [Go FIPS 140-3](https://go.dev/doc/security/fips140) | — | Module v1.0.0 → CMVP #5247 (Go 1.24.8+, 1.25.2+, 1.26). Module v1.26.0 → CMVP #5581, "available from Go 1.26.12, Go 1.27.5, and Go 1.28". **Neither release exists yet**, so earlier 1.27 releases include "an earlier iteration". `fips140=only` is not for production. |
| CycloneDX specification | tag 1.7.2 (`349314a9`, 2026-09-17) | Schema hashes in `docs/phase0/evidence/cbom-proof/schema-sha256-1.7.2.txt` |
| cyclonedx-go | v0.12.0 (2026-08-22), Apache-2.0 | 1.7 support; no runtime dependencies |
| cyclonedx-cli | v0.33.1 (2026-07-23) | Not executed |
| [PKIC CBOM profiles](https://pkic.github.io/cbom/) | Working Draft 0.1; register updated 2026-11-13; MIT | Profiles pinned to CycloneDX 2.0-dev (`76f185c`, 2026-10-23); 1.6 and 1.7 are "legacy"; `pkic:profile:` property namespace; `tlsGroups`/`cipherSuites` = supported set, `relatedCryptographicAssets` = in use; unknown never satisfies a MUST |
| CycloneDX issue #1031 | — | Ambiguity of `certificateProperties.fingerprint`, cited by Trivy's `crypto.go` |
| NIST SP 800-52 Rev. 2 | Aug 2019; planning note 2026-11-19 (Rev. 3 planned) | §3.1 version requirements (see ASSESSMENT D-19) |
| golangci-lint | v2.15.0 | v2 configuration schema; `golangci-lint migrate` |

## Not re-fetched (lower risk; verify in PR review)
RFC 8446, RFC 5280 + errata; the IANA TLS parameters registry (codepoints taken from Go source); FIPS 203/204; the NCCoE migration project; the Chrome Root Program policy page.

## US federal PQC and FedRAMP
See [US-FEDERAL-PQC.md](US-FEDERAL-PQC.md) (OMB M-26-15, EO 14412, NIST IR 8547 final, FedRAMP CR26 v33).

## Competitive and adjacent tools
See [COMPETITIVE.md](COMPETITIVE.md). Do not copy code without a licence review: SSLyze and pqc-inventory are AGPL; testssl.sh is GPL-2.0; TrustAtlas is GPL-3.0.
