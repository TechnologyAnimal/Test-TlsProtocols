# ADR-008 — Apache-2.0; legacy CLI flags via adapters with explicit states

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal (approved decision D2)

## Decision
Apache-2.0 is preserved; any licence change needs an explicit maintainer decision. Legacy single-dash flags remain accepted through an adapter over the new engine. **Incorrect semantics are not preserved.** Where legacy output printed a boolean for a non-observation, the adapter prints the explicit state, or `unknown` in the flat legacy formats (matching the original PowerShell tool), and documents the change. No Go binary was ever released, so no released consumer depends on the boolean semantics. New subcommands use the exit codes in `docs/specifications/cli.md`. Legacy exit codes are documented as-is until the adapter lands (PR-9).
