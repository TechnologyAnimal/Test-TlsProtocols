# Architecture

Status: reconciled 2026-12-04. Decisions are recorded in [adr/](adr/README.md).

```mermaid
flowchart TD
    T[Explicit targets] --> P[probe: resolve once, pinned dial, bounded pool]
    P --> E[evidence: immutable run document]
    TP[Trust profiles: Chrome RS reference dataset / system / user] --> C[chain: presented chain → constructed paths]
    E --> C --> E
    E --> V[policy: pure evaluation, explicit as-of]
    V --> A[assessment document: results + findings]
    E --> X[cbom: CycloneDX 1.7 projection]
    A --> D[diff]
    A & E --> O[cmd: text / JSON / exit codes]
```

## Packages and dependency direction

Everything depends on `internal/evidence`, and `internal/evidence` depends on nothing internal.

| Package | Responsibility | Must not |
|---|---|---|
| `cmd/test-tls-protocols` | Flag and subcommand parsing, rendering, exit codes, atomic file output, legacy adapter | Contain TLS, trust or policy logic |
| `internal/evidence` | Types, IDs, canonical serialization, digest, validation, JSON Schema, the canonical algorithm vocabulary and IANA name tables, and per-certificate facts (`CertificateAssets`, needed to validate content-addressed assets) | Perform I/O beyond encoding; import `crypto/tls`, `net`, `os`, CycloneDX or other internal packages (enforced by `TestImportBoundary`; `net` reaches the build only transitively via `crypto/x509`) |
| `internal/probe` | Target normalization, single DNS resolution, pinned dial, per-profile handshake capture, error classification, worker pool, deadlines, truncation | Assign verdicts; use PTR names; make second hidden connections |
| `internal/chain` | Path construction under explicit trust profiles (certificate facts come from `evidence.CertificateAssets`, moved there in PR-2); embedded Chrome Root Store reference dataset | Use ambient trust silently; fetch AIA, CT or revocation; claim browser verdicts |
| `internal/policy` | Rules (typed Go) → results and findings, with explicit as-of time; diff | Perform network access; read the clock implicitly; execute external policy code |
| `internal/cbom` | Projection of evidence to CycloneDX via `cyclonedx-go` | Modify evidence; claim complete inventory; place findings in the CBOM |
| `pkg/scanner` (legacy) | Deprecated; removed once the adapter lands | Grow |

Go interfaces exist only at real seams: the dialer (for tests) and the trust-profile source. There is no plugin runtime, microservice, database or DSL.

## Execution

1. Normalize targets and enforce scope.
2. Resolve each name once and record the resolution as an observation.
3. Schedule address × SNI × profile within budgets.
4. Capture `ConnectionState` from **one** handshake per attempt. Errors become typed observation states.
5. Build an immutable evidence document and construct trust paths per selected profile.
6. Evaluate with an explicit as-of time to produce an assessment document.
7. Render, or export the CBOM. Write files atomically.

Progress goes to stderr; machine output goes to stdout. Result ordering is canonical and independent of scheduling.

## Dependencies

- Go standard library for TLS, X.509 and networking.
- **Go 1.27 minimum, built with the latest patch** (ADR-010).
- `github.com/CycloneDX/cyclonedx-go`, pinned (ADR-003).
- `github.com/santhosh-tekuri/jsonschema/v6`, **test-only**, for schema validation.
- Lint and security tools are pinned in the separate `tools/` module so they never enter the product's dependency graph.

Each dependency records its justification, licence, maintenance status and alternatives. No custom cryptography.

## Trust, policy and data distribution

- Default scans fetch nothing beyond the handshake: no AIA, CT, revocation or trust updates.
- Trust profiles carry provenance (ADR-005).
- The Chrome Root Store reference dataset is embedded and pinned to a Chromium commit, and is refreshed only by a reproducible offline-verifiable script.
- System roots are labelled as a non-Chrome approximation. User-provided stores are supported.
- Policies ship with the binary and are versioned. Their identities are recorded in every assessment.
- A future update mechanism would require integrity, provenance, rollback protection and documented trust roots.
