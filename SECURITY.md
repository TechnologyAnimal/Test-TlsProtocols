# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it using [GitHub's private vulnerability reporting](https://github.com/TechnologyAnimal/Test-TlsProtocols/security/advisories/new). Do not open a public issue.

## Authorized Use

Use this tool only on systems you own or are explicitly authorized to assess. Scans perform read-only TLS handshakes that may be logged or trigger monitoring; the tool performs no exploitation and never collects private keys. A finding is not a certification, and a passing rule is not proof of security. Threat model: [docs/threat-model/THREAT-MODEL.md](docs/threat-model/THREAT-MODEL.md).

## Code Review

All contributions to this project are reviewed and approved by the sole maintainer before being merged. No code enters the main branch without review.

## Dependencies

- **Go binary:** The shipped binary links only the Go standard library. `go.mod` also pins two modules that are currently used **only by tests** (`go version -m` on a release binary lists no dependencies):
  - `github.com/CycloneDX/cyclonedx-go` v0.12.0 (Apache-2.0, no non-test dependencies). It becomes a runtime dependency when the CBOM exporter lands (ADR-003).
  - `github.com/santhosh-tekuri/jsonschema/v6` v6.0.2 (Apache-2.0), with `golang.org/x/text` v0.14.0 (BSD-3-Clause). Used for offline JSON Schema validation in tests.
- **Developer tools** (`tools/go.mod`, not linked into any binary): `golang.org/x/vuln` (govulncheck) and `golangci-lint`, pinned.
- **PowerShell module:** Zero external dependencies. Uses only built-in .NET libraries (`System.Net.Security.SslStream`, `System.Security.Cryptography`).

## Supply Chain

This project is developed and maintained by an individual in the **United States**. It is published under the [Apache License 2.0](LICENSE). There is no sponsoring organization.

For supply chain or Country of Origin (CoO) inquiries, [open a GitHub issue](https://github.com/TechnologyAnimal/Test-TlsProtocols/issues/new).
