# Contributing

Thank you for helping. Read [AGENTS.md](AGENTS.md), [docs/STATUS.md](docs/STATUS.md) and the relevant [specifications](docs/specifications/).

- Discuss architectural changes in an ADR ([docs/adr/](docs/adr/README.md)).
- Keep PRs small. Explain motivation, evidence and compatibility impact. Add **offline** regression tests and include the exact commands and results.
- Never use unauthorized targets or production secrets in tests. Tests use loopback fixtures.
- Local checks: `make check` runs gofmt, vet, tests, race, lint and govulncheck with tools pinned in `tools/go.mod`. Run `make help` for individual targets.
- Keep dependencies minimal and licence-compatible with Apache-2.0. Do not copy code from GPL or AGPL projects.
- No CLA or DCO is required unless the maintainer decides otherwise.
- Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). Do not post exploit details in public issues.
