# Pinned development tools

This separate module pins developer and CI tools so their dependency graphs never enter the product module. Run tools with `go tool -modfile=tools/go.mod <name>` from the repository root, or through the `Makefile`.

| Tool | Version | Purpose |
|---|---|---|
| `golang.org/x/vuln/cmd/govulncheck` | v1.10.0 | Known-vulnerability check for the module and the Go toolchain/stdlib |
| `github.com/golangci/golangci-lint/v2/cmd/golangci-lint` | v2.15.0 | Lint aggregator (config: `.golangci.yml`, v2 schema) |

To update: `cd tools && go get -tool <module>@<version> && go mod tidy`, then record the change in `docs/STATUS.md`.

`chrome-root-store/update.sh <chromium-commit>` refreshes the embedded Chrome Root Store reference dataset in `internal/chain/data/chrome-root-store/` (ADR-005). It is the only script that downloads trust material; scans never do. Review the diff and run `go test ./internal/chain`.
