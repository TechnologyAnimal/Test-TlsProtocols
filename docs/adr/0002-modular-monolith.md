# ADR-002 — Modular monolith

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal

## Decision
One static Go binary. Package boundaries follow `docs/ARCHITECTURE.md`. No services, daemons, plugin runtime or message bus.

## Alternatives
Services or agents add deployment, authentication and tenancy complexity before any demonstrated need.

## Revisit trigger
Measured orchestration or scheduling demand (Phase 6).
