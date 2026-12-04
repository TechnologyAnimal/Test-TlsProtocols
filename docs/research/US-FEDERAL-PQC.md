# US federal PQC reporting and FedRAMP: what applies to this tool

Researched 2026-12-04. **[V]** = verified by reading the primary text (quotes below). **[R]** = reported by a delegated research pass from primary sources but not re-read. **[U]** = unconfirmed. Deadlines marked "computed" are derived from a document date and are not stated in the document.

## Summary

- **No federal or FedRAMP source mandates a report format for cryptographic inventories.** None names CycloneDX. Native JSON plus a CycloneDX 1.7 CBOM remains the right output set.
- A **federal CBOM definition is coming**: EO 14412 §5(d) tasks CISA, with NIST, to publish "the minimum elements for a cryptographic bill of materials" within 270 days (computed: about 2027-03-19). Track it, and keep the CBOM field mapping easy to change.
- **FedRAMP Consolidated Rules 2026 (CR26) contain no PQC requirement.** The crypto rules are about documenting and using CMVP-validated modules. Validation cannot be observed remotely, and this tool must not claim it.
- The observable federal requirements map onto rules we already plan (PQC-KEX-001, TLS-LEGACY-001) plus a few candidate additions (below). They are readiness evidence, not compliance determinations: applicability (high-value asset, high-impact, national security system) is organizational context the tool does not have.

## Sources

| Source | Status | What matters here |
|---|---|---|
| **FedRAMP CR26**, rules dataset v33 (`FedRAMP/rules` `43e916b`, last_updated 2026-12-03) | Final [V] | Only "Cryptographic Module Use" (CMU): CMU-CSO-CMD providers MUST document modules and their CMVP validation status; CMU-CSO-UVM MAY/SHOULD/MUST (class A–B/C/D) use validated modules; CMU-CSO-CAT SHOULD default agency tenants to validated modules. Related KSIs: KSI-SVC-SIN (encryption), KSI-SVC-VCM (validating communications), KSI-SVC-ASM (automated key and certificate management), KSI-PIY-GIV (automated inventories). AGU-AGC-GRC: agency tools MUST produce and ingest **OSCAL and JSON**. No "quantum" or "post-quantum" text anywhere in the dataset. |
| FedRAMP RFC-0035, Cryptographic Module Use Rules Updates (closed 2026-11-17) | Proposal [R] | States it does not set PQC requirements; proposes that adding a non-validated algorithm (e.g. a hybrid) alongside a validated module is not a transformative change. |
| **OMB M-26-15**, Execution of the Migration to PQC (2026-06-24) | Final [V] | TLS 1.3 support by **2030-01-02**. Appendix: network scanners "to detect protocols and cipher suites … should populate a central Cryptographic Bill of Materials (CBOM)". No CBOM schema or fields. Agency migration plans name the inventory tools used. |
| **EO 14412** (FR Doc. 2026-12909) | Final [V] | High-value assets and high-impact systems: PQC key establishment by **2030-12-31**, PQC signatures by **2031-12-31**. §5(d): CISA + NIST CBOM minimum elements, "to enable the automated assessment of the cryptographic assets". A FAR rule for contractors is also tasked [R; not yet seen]. |
| **NIST IR 8547**, Transition to PQC Standards | **Final, October 2026** [V]; content [R] | RSA, ECDSA, ECDH, DH (≥ 112-bit) and EdDSA: deprecated after 2030, disallowed after 2035. The draft's earlier 2030 disallowance for 112-bit is gone. |
| OMB M-23-02 (2022) | In force; relation to M-26-15 [U] | Annual inventory to ONCD and CISA, 9 fields per system. Only field 4 (algorithm, service, key length) is machine-collectable (CISA ACDI strategy, 2024). Submitted via a CyberScope spreadsheet [R]. |
| CISA, Product Categories for Technologies That Use PQC Standards (2026-01-23) | Published [R] | Web browsers and servers: "widely available", mainly key establishment. |
| NSA CNSA 2.0 | [U]: primary PDFs not retrievable | Reported: ML-KEM-1024 only; X25519MLKEM768 and the other IETF hybrids **not** CNSA 2.0 compliant (per a reported NIAP TD). Do not encode until verified. |
| NIST SP 800-52 | Rev. 2 is current; Rev. 3 not yet drafted [R] | PQC support is a planned addition. |
| NCCoE SP 1800-38 | Preliminary drafts [R] | No inventory data format. |

Primary URLs: https://github.com/FedRAMP/rules (fedramp-consolidated-rules.json), https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf, https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf, https://csrc.nist.gov/pubs/ir/8547/final, https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards, https://github.com/FedRAMP/community/discussions/179.

## What the tool can and cannot evidence

Can (from remote observation of what this client negotiated):
- TLS 1.3 support; legacy TLS versions.
- Whether a hybrid or pure ML-KEM group was negotiated (evidence toward PQC key establishment).
- Certificate-chain signature algorithms and key types (evidence toward PQC signatures).
- Classification of each observed algorithm against the IR 8547 deprecation and disallowance dates.
- The algorithm fields of an M-23-02-style inventory (field 4).

Cannot:
- CMVP or FIPS 140 module validation (FedRAMP CMU rules). This is consistent with ADR-006: scanner mode, module validation, observed remote algorithms and compliance stay separate.
- Organizational fields (FISMA ID, FIPS 199 category, HVA status, hosting, data lifetime).
- Whether a server is "PQC-capable" beyond what it negotiated with this client.
- Internal, at-rest or code-level cryptography.

## Recommendations (proposals; not authorized work)

1. **No new output format now.** No mandated format exists. Do not build OSCAL or M-23-02 exports in the MVP. Revisit after CISA publishes the CBOM minimum elements, then map them onto the CycloneDX projection (PR-7) and document gaps.
2. **Candidate rules for PR-5 or a post-MVP policy pack**, each with the source URL and an `announced` lifecycle where the date is in the future, and never phrased as compliance:
   - `TLS13-SUPPORT-001`: TLS 1.3 supported (M-26-15, 2030-01-02).
   - `IR8547-ALG-001`: observed quantum-vulnerable algorithms, with deprecated-after-2030 / disallowed-after-2035 dates.
   - PQC-KEX-001 (already planned) cites M-26-15 and EO 14412 as context.
   - CNSA 2.0 only after the primary source is verified.
3. **OSCAL** is relevant only if FedRAMP users need assessment results in their packages. Defer to Phase 2+ and decide on user demand.
