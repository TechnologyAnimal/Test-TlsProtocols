# Chrome Root Store reference dataset

Embedded by `internal/chain` (ADR-005). Do not edit these files by hand: run
`tools/chrome-root-store/update.sh <chromium-commit>` and review the diff.
`go test ./internal/chain` checks every file against `provenance.json` and the
anchors against the textproto.

| File | Content |
|---|---|
| `root_store.textproto` | Upstream, verbatim: anchors by SHA-256 and their constraints |
| `root_store.pem` | PEM blocks of upstream `root_store.certs` (the openssl text dump is dropped) |
| `additional.pem` | PEM blocks of upstream `additional.certs` |
| `LICENSE` | Chromium's BSD-3-Clause licence |
| `provenance.json` | Commit, URL, retrieval date (UTC), upstream and embedded SHA-256 digests |

The TLS anchors are all `trust_anchors` plus the `additional_certs` marked
`tls_trust_anchor`. Upstream constraints are recorded as profile metadata and are
not evaluated. This is reference data, not Chrome's verifier.
