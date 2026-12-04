# TLS discovery and trust evaluation

Status: reconciled 2026-12-04 (ADR-005, ADR-006, ADR-007). Implemented in PR-3 (probe) and PR-4 (chain).

## Probe requirements
- **Targeting.** Each target has an explicit address, port and SNI. The verification name is independent of the socket address. The original input and its normalized form (IDNA where supported) are preserved. **Each name is resolved once per run**, and the resolution is recorded as an observation, including DNS failures. Dialing uses the pinned addresses. **The dial target, SNI and verification name are never derived from reverse DNS.** IPv6 bracket syntax is supported.
- **One handshake per attempt.** Each attempt is one connection (context-aware dial and handshake, absolute deadlines, deterministic close) and records `tls.ConnectionState` from that same handshake. There are no hidden second connections. Session resumption is disabled. Recorded fields:
  - version
  - cipher suite (IANA code and name)
  - `CurveID` (IANA code and name)
  - ALPN
  - `HelloRetryRequest`
  - `ECHAccepted`
  - `DidResume`
  - peer chain (DER, in presented order)

  In TLS 1.3 the cipher suite identifies neither the key exchange nor the authentication.
- **Capture-only verification.** Discovery uses `InsecureSkipVerify` solely to collect evidence. Trust is evaluated afterwards: `x509.Verify` runs per trust profile, with explicit roots, intermediates, time and expected name. Presented order is distinct from constructed paths.
- **No fetching.** No AIA, CT or revocation fetching. An incomplete chain leaves path-dependent rules `indeterminate`. An absent root is not safe. OS roots are not Chrome roots. `x509.Verify` is not Chrome's verifier and may not enumerate every browser path.

## Observation states
| State | Meaning | Examples |
|---|---|---|
| `observed` | Handshake completed; values recorded | — |
| `rejected` | Positive, attributable rejection **of this offer** by the peer | `remote error: tls: protocol version not supported` in response to a min=max version offer |
| `inconclusive` | The attempt ran but the outcome is not attributable | Timeout after connect, EOF, reset, generic `handshake_failure`, parse error, capture-trust error |
| `unreachable` | Could not reach the endpoint | DNS failure, connection refused or timeout before TCP connect |
| `unsupported_by_scanner` | The scanner cannot make this offer | SSL 3.0 in Go; TLS 1.0/1.1 or standalone X25519 in FIPS mode; peer key refused by FIPS mode |
| `not_attempted` | Out of scope, budget or truncation | Address cap reached; canceled before start |

A rejection applies only to the specific offer. It is **never** global server incapability. A handshake failure is not automatically "unsupported".

## Go 1.27 capability notes (verified 2026-12-04)
- **Available:** `CurveID` (incl. X25519MLKEM768 = 4588, SecP256r1MLKEM768 = 4587, SecP384r1MLKEM1024 = 4589, MLKEM1024 = 514), `HelloRetryRequest`, `ECHAccepted`, and `x509.Certificate.RawSignatureAlgorithm`. ML-DSA certificates and the TLS 1.3 signature schemes MLDSA44, MLDSA65 and MLDSA87 are supported.
- **Not observable:** the peer's CertificateVerify signature scheme. This is recorded as a limitation and **never inferred** from the certificate signature algorithm.
- **Alert classification.** Over TCP, a peer alert surfaces as `*net.OpError{Op: "remote error"}` wrapping an unexported type. It does **not** unwrap to `tls.AlertError`, which is documented for QUIC. The classification adapter uses only exported types (`*net.OpError`, `*tls.CertificateVerificationError`, `*tls.RecordHeaderError`, context errors, `net.Error.Timeout`) and stable alert description strings, through one function pinned by per-Go-version tests. Anything unrecognized becomes `inconclusive`. A TLS 1.2 group mismatch surfaces as generic `handshake_failure` and is `inconclusive`. No `go:linkname`, no reflection into unexported state, no TLS fork.
- **FIPS mode** (`crypto/fips140.Enabled`) restricts the client to TLS 1.2/1.3, approved groups (hybrids, MLKEM1024, P-256/384/521; no standalone X25519) and approved peer certificate keys. Probes made impossible by these restrictions are `unsupported_by_scanner`. The scanner's mode and module version are recorded in run metadata.

## Profiles (v0.1)
- `default`: Go client defaults, TLS 1.2–1.3. Represents the *Go client*, not a browser.
- `tls10`, `tls11`, `tls12`, `tls13`: each with min = max.
- SSL 3.0 is always `unsupported_by_scanner`.
- Deferred: hybrid-only and classical-only comparison profiles, and per-group enumeration (offering one group per attempt). The group offered is not the group negotiated. Hybrid key agreement does not imply post-quantum authentication.

## Limits (initial; validated in PR-3 tests)
- Default workers 16, with a documented ceiling.
- Timeouts: connect 3 s, handshake 5 s, target 30 s.
- Per target: at most 16 addresses and 12 profiles. Truncation is recorded as `not_attempted`.
- No automatic retries.
- Output, cancellation and global caps are enforced.
- No public hosts in required tests.

## Implementation notes (PR-3)

`internal/probe`. API: `ParseTarget(s, defaultPort)`, `Run(ctx, targets, Options) (*evidence.Evidence, []evidence.Issue, error)`. Seams: a `Resolver` (`LookupNetIP`) and a `Dialer` (`DialContext`), used by tests to stay off the network.

- **Targets.** `host`, `host:port`, `[ipv6]:port`, `[ipv6]` or a bare IPv6 literal. URLs are rejected. Ports must be 1–65535 (fixes D-14 and D-23 for the new engine). The SNI is the operator's `ServerName`, else the DNS name for a name target, else none. An IP literal is never accepted as SNI (RFC 6066). The same host and port with different SNIs are separate attempts, distinguished by observation `sequence`.
- **Resolution.** Each distinct DNS name is resolved once with `LookupNetIP("ip")`, with its own timeout (`ResolveTimeout`, default 5 s; the spec had none). Addresses are unmapped, deduplicated and sorted. Zoned addresses are dropped, because a zone is not a stable endpoint identity. IP targets are never resolved, forward or reverse.
- **Attempts.** One TCP connection and one `HandshakeContext` per target × address × profile. No ALPN, no session cache, no ECH. The connect and handshake timeouts and the per-target budget (started by the target's first attempt) are contexts with distinct causes, so an interrupted attempt records which limit stopped it.
- **Effective offer.** Recorded only for version-pinned profiles. Groups, suites and signature schemes follow crypto/tls defaults and are left unrecorded (run limitation `tls.effective_offer_partial`).
- **Classification.** Only a `protocol version not supported` alert in reply to a version-pinned offer is `rejected`. Every other alert, including generic `handshake failure`, is `inconclusive` with reason `tls_alert` and the alert text. Windows uses the Winsock error numbers for refused, reset and unreachable.
- **Truncation.** Addresses beyond `MaxAddresses` are recorded as a run truncation (`address_cap`, with the count), not as per-address `not_attempted` observations, so output stays bounded when DNS returns many addresses. Attempts not started because of the budget or cancellation are `not_attempted` observations and are also counted in run truncations. Completeness is `partial` with truncations and `aborted` after cancellation.
- **Deviation from "Limits".** There is no per-target profile cap: at most 6 profiles exist. There is no global attempt cap yet; the CLI (PR-6) bounds the number of targets.
- **Not yet wired.** The CLI still uses the legacy engine until PR-6 and PR-9. Trust paths come in PR-4.
