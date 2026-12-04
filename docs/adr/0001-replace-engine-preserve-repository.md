# ADR-001 — Replace the scanner engine; preserve the repository

Status: **Accepted** (Phase 0 review, 2026-12-04) · Owner: maintainer (TechnologyAnimal) · Supersedes: row in Phase 0 `0001-foundation.md` proposal

## Context
`feat/go-scanner-fips-ci` @ `6d94d9a` adds about 730 production LOC. Its result model is a per-protocol boolean: unreachable, client-incapable, trust failure and rejection all collapse to `false`. Phase 0 confirmed false-green paths (D-01, D-02, D-03) and evidence misattribution (D-03, D-05). No Go release, tag or external API consumer exists.

## Decision
Keep the repository, its history, the Apache-2.0 licence, the module path, useful utilities and the legacy CLI flag surface. Build a new engine in `internal/` (ADR-011) around the native evidence model (ADR-012). Re-host legacy flags as an adapter over the new engine (ADR-008). `pkg/scanner` becomes deprecated and is removed once the adapter lands.

## Alternatives
Incrementally patching `pkg/scanner` keeps the boolean model and the hidden second handshake. A greenfield repository loses history, contributors and licence continuity.

## Consequences
Legacy output semantics change where they were wrong; the changes are documented in migration notes. Characterization tests (PR-1) pin current behaviour so every change is deliberate.

## Validation
PR-1 goldens; mandatory negative fixtures; the adapter's golden diffs are limited to documented D-xx fixes.
