# Roadmap

Motivation: Chrome's announced intended P-256 CA distrust "as of March 15, 2027". Recommended target: a v0.1 release candidate before mid-February 2027 (maintainer decision pending), without sacrificing correctness. No other dates are committed.

| Phase | Deliverable | Gate |
|---|---|---|
| 0 | Verified baseline, reconciled docs and ADRs, PR plan | **Done:** conditional GO, D1–D5 approved (2026-12-04) |
| 1 | Walking skeleton: PR-1..PR-9 in [BACKLOG.md](BACKLOG.md) (probe → evidence → chain → policy → CBOM → diff → legacy adapter) | Loopback fixture matrix, schema and semantic CBOM validation, honest states |
| 2 | Hybrid group enumeration, restricted FIPS build, Chrome Root Store constraints, batch benchmarks, CSV outputs, `capabilities` | Mandatory fixture matrix; no false passes |
| 3 | Release hardening: signed binaries, SBOM, provenance, docs; identical-fixture competitive comparison; independent review | Release checklist ([specifications/release.md](specifications/release.md)) |
| 4 | Local certificate stores and SSH, local history, CycloneDX 2.0 export, richer policy | Demonstrated adoption and demand |
| 5 | Kubernetes, cloud and code integrations; ownership graph | Provider contracts and threat-model update |
| 6 | Optional orchestration, scheduling and exceptions workflow | Product-market validation; tenant-isolation threat model |

Deferred: dashboards, distributed agents, a custom policy DSL, active remediation, monetization and permanent naming. The roadmap is re-evaluated against user feedback, not feature counts.
