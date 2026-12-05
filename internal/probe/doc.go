// Package probe discovers TLS endpoints and records what it observed as native
// evidence (internal/evidence). It assigns no verdicts.
//
// Rules this package enforces (docs/specifications/tls-probing.md):
//
//   - Explicit targets. Each target has an address or DNS name, a port and an
//     optional server name. The dial address, SNI and verification name are
//     never derived from reverse DNS.
//   - Each DNS name is resolved once per run, and the resolution is recorded as
//     an observation, including failures. Probes dial the resolved addresses.
//   - One connection and one handshake per attempt. The recorded values come
//     from that handshake. There are no hidden second connections and no
//     session resumption.
//   - Capture-only verification: the handshake skips certificate verification
//     so the presented chain can be recorded; trust is evaluated later and
//     separately (PR-4).
//   - Conservative classification: only a specific, attributable rejection of
//     this offer is "rejected". Anything unrecognized is "inconclusive".
//   - Offers the scanner cannot make (SSL 3.0; TLS 1.0 and 1.1 in FIPS 140-3
//     mode) are "unsupported_by_scanner" and make no connection.
//   - Bounded work: a worker pool, per-phase timeouts, a per-target time
//     budget, an address cap, and cancellation. Work not done is recorded as
//     not_attempted or as a run truncation, never silently dropped.
//
// The peer's CertificateVerify signature scheme is not exposed by crypto/tls.
// It is recorded as a limitation and never inferred.
package probe
