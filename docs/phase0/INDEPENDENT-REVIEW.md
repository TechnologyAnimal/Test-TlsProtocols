# Independent review outcome (2026-12-04)

Source: maintainer message approving the Phase 0 assessment. This file condenses the decisions and refinements so they persist outside the conversation. Where it conflicts with [ASSESSMENT.md](ASSESSMENT.md), this file takes precedence.

## Verdict

- Agrees with the **conditional GO for Phase 1** and the **NO-GO for merging or releasing** the current scanner.
- Approved D1–D5 (see [../STATUS.md](../STATUS.md)).
- Authorized: reconcile the engineering package, create a local development branch from the verified base, and implement PR-1 and PR-2 as independently reviewable changes.
- Not authorized: merging into the default branch, releases, publishing assessment materials, or pushing remotely.

## Refinements to incorporate (and where they are applied)

| # | Refinement | Applied in |
|---|---|---|
| 1 | CycloneDX CBOM generation is **not** a differentiator (Trivy, Syft #5190, PQBlocks, TrustAtlas, pqc-inventory, PKIC tooling registry). Prioritize correctness, evidence quality, interoperability, policy evaluation, remediation verification, portability and operational simplicity. No "first/only" claims. | `docs/PRODUCT.md`, `docs/research/COMPETITIVE.md` |
| 2 | Use the latest stable, security-patched Go satisfying the 1.27 minimum. Verify Go 1.27.5 (the release history lists 1.27.4). Keep scanner operating mode, module validation, observed remote algorithms and remote compliance separate. FIPS packaging must not delay the MVP. No unsubstantiated FIPS claims. | ADR-006, ADR-010, `go.mod`, CI |
| 3 | The Chrome Root Store is a versioned **reference dataset**, not Chrome's verifier. Keep source, commit, retrieval date, digest, licence, constraints, metadata and limitations. Provide a reproducible update mechanism with no silent runtime downloads. Support user-provided trust stores and keep the trust-profile identity in observations. Distinguish presented chains, constructed trust paths, observed affected CA keys and predicted browser behaviour. March 15, 2027 is the announced *intended* date: invent no time of day, release version or platform behaviour. | ADR-005, `docs/specifications/policy.md`, evidence model |
| 4 | PR-2 is foundational. The evidence model is extensible beyond TLS, with no TLS assumptions in common types. It separates targets from endpoints, requested from effective configuration, capabilities and limitations, immutable observations, assets and identities, relationships, policy results, and findings and remediation. Observation states: `observed`, `rejected`, `inconclusive`, `unreachable`, `unsupported_by_scanner`, `not_attempted`. Policy outcomes: `pass`, `fail`, `indeterminate`, `not_applicable`, `not_evaluated`. A rejection is not universal. Missing evidence never becomes a pass. Define versioning, serialization, identity, validation, dedup, ordering and compatibility, and document and test the invariants. | `internal/evidence`, `docs/specifications/evidence-model.md`, ADR-012 |
| 5 | Pin `cyclonedx-go`. Keep the evidence model independent of CycloneDX types. Keep full-DER and SPKI fingerprints, observation IDs and bom-refs separate. Don't map full-DER fingerprints into fields with other semantics, and omit ambiguous optional fields. Use registered algorithm identifiers, keep the IANA identifiers of hybrid groups, and use documented extension properties where needed. Avoid deprecated 1.7 fields. PR-2 includes a CycloneDX proof fixture validated against a pinned schema **and** checked semantically. Study PKIC CBOM work. | PR-2 proof test, `docs/specifications/cyclonedx.md` |
| 6 | No dependence on undocumented Go TLS internals: no `go:linkname`, no reflection into unexported state, no TLS fork. Report unobservable facts as limitations. Never infer the negotiated signature scheme from the certificate signature. Error-classification workarounds must be narrow, reproducible, tested and conservative. | `docs/specifications/tls-probing.md`, ADR-006 |
| 7 | Complete the previously blocked checks where possible. Pin lint and security tools. Run CI on development branches and PRs. Replace external-site tests with local fixtures. Keep external tests optional and separate. Document checks that cannot run. Flag disabled private vulnerability reporting. | PR-1, `docs/STATUS.md` |
| 8 | MVP = trustworthy TLS discovery, Chrome 2027 exposure, PQC readiness, native evidence and CycloneDX CBOM. Defer databases, central management, agents, broad discovery, commercialization, permanent naming and a general policy language. Don't overengineer. | `docs/PRODUCT.md`, `docs/ROADMAP.md` |
| 9 | Reporting requirements at PR-2 completion (branch and commit IDs, changes, ADRs, file inventory, schema and fixtures, CBOM proof and validation, test and CI results, risks, deviations, backlog, PR-3 proposal). | `docs/STATUS.md`, final report |

## Research performed for the refinements (2026-12-04)

Summarized in [../research/COMPETITIVE.md](../research/COMPETITIVE.md) and [../research/SOURCES.md](../research/SOURCES.md).
