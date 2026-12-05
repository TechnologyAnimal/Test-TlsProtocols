# Product requirements

Status: reconciled 2026-12-04 (Phase 0 package + assessment + independent review). The product name is provisional; the working executable is `test-tls-protocols`.

## Mission

Discover, inventory, assess and track cryptographic dependencies; explain risk, plan migration and verify remediation. The lead use cases are practical:

- **Chrome's announced intended distrust of ECDSA P-256 CA keys** (as of March 15, 2027, per the 2026-12-03 announcement).
- **Hybrid post-quantum key-exchange readiness.**

Speculative cryptanalysis is not a use case.

## Positioning

CycloneDX CBOM generation is **not a differentiator**. Trivy (container images, 1.7), pqc-inventory (live TLS/SSH, 1.6), PQBlocks (source and TLS, 1.6) and 41 tools in the PKIC registry already generate CBOMs, and Syft has certificate inventory in progress. Hybrid group detection already exists in SSLyze 7.0.0, testssl.sh, tlsx and pqc-inventory. See [research/COMPETITIVE.md](research/COMPETITIVE.md).

We compete on quality, not novelty. In priority order:
1. **Correctness.** No false pass; explicit observation states; rejection is specific to an offer.
2. **Evidence quality.** Same-handshake capture; pinned address + SNI; full presented chain; key and signature kept distinct; provenance for scanner, trust profile and policy.
3. **Interoperability.** Standards-conformant CycloneDX 1.7 (2.0 later) using registered identifiers, validated by schema and by semantic tests.
4. **Cryptographic policy evaluation.** Versioned, sourced rules with lifecycle (announced vs effective) and honest `indeterminate` results.
5. **Remediation verification.** Offline re-evaluation and a diff that distinguishes resolved from unscanned.
6. **Portability.** A single static binary for Linux, macOS and Windows on amd64 and arm64; no account or service.
7. **Operational simplicity.** Predictable CLI, CI exit codes and bounded resources.

We make no claim to be first or only. Comparative statements require reproducible evidence on identical fixtures.

The Chrome P-256 announcement is a timely hook. In the sources reviewed on 2026-12-04, no tool documents chain-level P-256 CA exposure checks, but this window is expected to close quickly.

## Users and jobs

| Persona | Job | Success |
|---|---|---|
| Platform/SRE | Assess owned endpoints before the browser deadline | Affected services and the exact CA certificates and keys; a remediation list |
| Security engineer | Inventory cryptographic dependencies | Reproducible observations and a validated CBOM |
| DevSecOps | Prevent regressions | Predictable CI exit codes and versioned policy |
| PKI owner | Verify a replacement chain | Before/after comparison under comparable trust inputs |
| Regulated enterprise | Explain what was assessed | Evidence, scope, limitations and provenance; no invented compliance |

## v0.1 scope (MVP)

The MVP is a trustworthy **TLS cryptographic discovery, Chrome 2027 exposure, PQC readiness, native evidence and CycloneDX CBOM** tool.

- Explicit targets (host[:port], `--sni`, `--ip`, CSV with the legacy `Server,Port` header plus optional `SNI`, `IP`, `Owner`). All resolved addresses, capped with truncation recorded. Bounded workers and deadlines.
- One handshake per (address, SNI, profile); capture-only verification; explicit observation states.
- Full presented chain; per-certificate key algorithm, size and curve; signature algorithm; full-DER and SPKI SHA-256.
- Constructed trust paths under named trust profiles: the Chrome Root Store reference dataset, system roots and user-provided stores.
- Rules: Chrome P-256 CA exposure (announced), leaf P-256 advisory, hybrid key-exchange observation, legacy TLS versions, certificate expiry, name match, profile-specific trust.
- Native evidence JSON; offline `evaluate`; `export --format cyclonedx` (1.7); minimal `diff`; `version`.
- Legacy flags kept through an adapter with explicit states (ADR-008).
- A reproducible cross-platform release with checksums, SBOM and signatures.

**Deferred** to v0.2 or later: hybrid group enumeration, a restricted FIPS build, evaluation of Chrome Root Store constraints, data-driven policy packs, CSV output for new commands, `capabilities`, `--require-complete`, exceptions, CycloneDX 2.0 export, and performance SLOs.

## Non-goals (v0.1)

- Internet-wide scanning, CIDR or subdomain expansion, or exploit testing.
- Private-key extraction or credentialed probes.
- Automated certificate issuance.
- Browser-equivalence guarantees.
- Full cipher enumeration.
- Source code, SSH, cloud or Kubernetes discovery.
- Databases, dashboards, daemons, distributed agents, central management or SaaS.
- A general-purpose policy language.
- Risk scores.
- Compliance certification. In particular there is **no FIPS compliance claim**: see ADR-006.
- Merkle Tree Certificates.
- Commercialization and permanent naming.

The evidence model is designed to extend to these later without speculative implementations.

## Differentiation hypotheses (to validate; do not claim)

1. Explicit separation of observed, rejected, inconclusive, unreachable, unsupported-by-scanner and not-attempted evidence, with no false green.
2. Policy re-evaluation against saved evidence without network access.
3. Chain-level CA-key exposure with constructed trust paths per named profile, and Chrome's verdict marked unknown.
4. Remediation verification by comparable-coverage diff.

Validate these on identical fixtures against testssl.sh, SSLyze, tlsx, pqc-inventory and Trivy (Phase 3 spike). Interview platform and PKI owners about whether findings drive remediation.

## Proposed metrics (not measured)

- Zero false passes on the mandatory negative fixtures.
- Every released CBOM example is schema-valid and semantically checked.
- Deterministic output for the same evidence, policy and as-of time.
- Cancellation and limits verified under load.
- 1,000 local endpoints with CPU, memory and file descriptors recorded and no leaks.
- No telemetry by default.

## Commercial direction

Deferred. No paywall and no proprietary schema in the MVP. Naming and licence changes require an explicit maintainer decision and a trademark review.
