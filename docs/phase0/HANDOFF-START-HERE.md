# Phase 0 handoff

**Prepared:** 2026-12-04 | **Status:** proposed engineering baseline; not implemented or tested.

Repository: https://github.com/TechnologyAnimal/Test-TlsProtocols

Base: `feat/go-scanner-fips-ci`. Preserve original history and Apache-2.0 licensing; verify the license locally. Use working executable name `test-tls-protocols` until naming is decided. All new package paths, options and schemas are proposals until approved through the repository assessment.

## Apply safely

1. Open the repository locally in Claude Code. Confirm the working tree is clean (do not discard changes). Fetch and inspect branches, pin the base commit SHA and create a separate development branch or worktree from the verified Go branch.
2. Extract this archive into a **temporary directory outside the repository**. Ask Claude to inspect the package and reconcile every file with existing repository documents before copying/merging. Do not overwrite existing files wholesale.
3. Use `CLAUDE-KICKOFF.md` as the initial prompt. Phase 0 includes baseline validation and an implementation plan; no feature implementation before the Phase 0 review gate.
4. Return the assessment, proposed ADR changes, baseline test results and ordered PR plan for independent review. Then authorize implementation in bounded increments.

## Reading order

- PRODUCT.md, ARCHITECTURE.md, ROADMAP.md
- AGENTS.md and CLAUDE.md
- docs/specifications/{evidence-model,cli,policy,cyclonedx,tls-probing,testing,release}.md
- docs/adr/0001-foundation.md
- docs/threat-model/THREAT-MODEL.md
- docs/research/{SOURCES,BASELINE-REVIEW}.md
- BACKLOG.md, SECURITY.md, CONTRIBUTING.md

## Verification limits

The repository branch could not be fetched or cloned in the current environment. Prior conversation observations about the branch are hypotheses to verify, not newly tested findings. The official Chrome announcement, Go documentation and CycloneDX 1.7 reference were checked on 2026-12-04. Exact browser enforcement behavior, dependency versions, schema mapping, throughput, and every source-code claim require validation. No source code, CI configuration, upstream repository or existing release was modified. No security certification is claimed.
