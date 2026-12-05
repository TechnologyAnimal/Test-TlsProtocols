# ADR-004 — Policy as typed Go rules with versioned metadata

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal

## Decision
In v0.1, rules are Go code. Each rule carries metadata: a stable ID, a semver, its source URL and date, a lifecycle (`announced` or `effective`), applicability, the evidence it requires, severity, rationale and remediation. Evaluation is a pure function of an evidence document, a rule set and a context (explicit as-of time, selected trust profiles). Outcomes are `pass`, `fail`, `indeterminate`, `not_applicable` and `not_evaluated` (ADR-012). Missing or insufficient evidence yields `indeterminate` or `not_evaluated`, never `pass`.

## Not in v0.1
Data-driven policy packs, local pack files, a general policy language, OPA or Rego, or any executable policy.

## Revisit trigger
A second independent policy source (for example a federal pack), or user demand for local rules.
