# internal/evidence test data

| Path | Content | Regenerate |
|---|---|---|
| `evidence/v1/*.json`, `assessment/v1/*.json` | Canonical fixtures (see docs/specifications/evidence-model.md §10) | `go test ./internal/evidence -run TestGenerateFixtures -update`, then the full suite, then review the diff |
| `cyclonedx/proof/complete.cdx-1.7.json` | Golden CycloneDX 1.7 projection of `evidence/v1/complete.json` | `go test ./internal/evidence -run TestCycloneDX17Proof -update` (after fixtures) |
| `cyclonedx/1.7.2/` | Official CycloneDX schemas from spec tag `1.7.2` (commit `349314a9`), unmodified, Apache-2.0 (CycloneDX specification). Verified against `SHA256SUMS` by the tests | Update deliberately: fetch the new tag, update `SHA256SUMS`, record it in docs/STATUS.md |
| `fuzz/` | Fuzz corpus entries, if any are added | — |

Fixture certificates and keys are generated on demand and are **not** reproducible from a seed (Go 1.26+ ignores caller-supplied randomness), which is why fixtures are committed. All names and addresses are reserved for documentation (`example.test`, 192.0.2.0/24, 2001:db8::/32). No private keys are stored.
