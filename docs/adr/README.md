# Architecture decision records

One decision per file. Status values: Proposed, Accepted, Superseded, Rejected. To change a decision, add a new ADR that supersedes the old one; don't rewrite history. The Phase 0 proposal table is preserved in [0000-phase0-proposal.md](0000-phase0-proposal.md).

| ADR | Title | Status |
|---|---|---|
| [001](0001-replace-engine-preserve-repository.md) | Replace the scanner engine; preserve repository | Accepted |
| [002](0002-modular-monolith.md) | Modular monolith | Accepted |
| [003](0003-native-evidence-and-cyclonedx-projection.md) | Native evidence is authoritative; CycloneDX is a projection via cyclonedx-go | Accepted |
| [004](0004-policy-as-typed-go-rules.md) | Policy as typed Go rules with versioned metadata | Accepted |
| [005](0005-trust-profiles-and-chrome-reference-dataset.md) | Trust profiles and the Chrome Root Store reference dataset | Accepted |
| [006](0006-crypto-mode-validation-and-compliance-separation.md) | Separate scanner crypto mode, module validation, remote observation and compliance | Accepted |
| [007](0007-authorized-targets-and-offline-defaults.md) | Authorized explicit targets; offline defaults; never derive targets from PTR | Accepted |
| [008](0008-license-and-cli-compatibility.md) | Apache-2.0; legacy CLI flags via adapters with explicit states | Accepted |
| [009](0009-no-database.md) | No database in the MVP | Accepted |
| [010](0010-go-toolchain-baseline.md) | Go 1.27 minimum; latest patched toolchain | Accepted |
| [011](0011-internal-packages.md) | New code in `internal/` packages | Accepted |
| [012](0012-native-evidence-contract.md) | Native evidence contract and versioning | Accepted |
