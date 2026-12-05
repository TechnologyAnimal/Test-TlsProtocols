# ADR-000 — Phase 0 proposal table (historical; superseded by ADR-001..012)

| ADR | Decision | Alternatives and tradeoff | Revisit trigger |
|---|---|---|---|
| 001 | Evolve existing Go branch | Rewrite loses history and working behavior; Go stdlib limited probing | Verified blocker in native engine |
| 002 | Modular monolith | Services add deployment complexity | Measured orchestration need |
| 003 | Immutable native evidence + CycloneDX 1.7 export | CBOM-only loses probe and policy semantics | Standard adds sufficient evidence primitives |
| 004 | Pure offline policy evaluation with typed predicates | OPA/custom DSL adds dependency and trust complexity | User demand beyond typed rules |
| 005 | Explicit trust snapshots, no browser parity claim | Ambient OS roots convenient but inaccurate for Chrome | Browser parity test suite and approved snapshot source |
| 006 | Discovery vs restricted crypto mode | Single restrictive scanner misses evidence; no remote FIPS claim | Validated alternative architecture |
| 007 | Authorized explicit targets and offline defaults | Automatic discovery increases scope/privacy risk | Scoped provider design and opt-in |
| 008 | Preserve Apache-2.0 and CLI compatibility | Rename/relicense creates friction | Maintainer-approved product and compatibility decision |
| 009 | No database in MVP; native JSON files | DB aids history but adds migration/ops | Demonstrated scale need |

Status: proposed, not accepted. Record context, alternatives, consequences, validation, date, status and owner for each decision in separate ADR after Phase 0. User has agreed to Go branch direction and CycloneDX interoperability; exact implementation remains subject to review.
