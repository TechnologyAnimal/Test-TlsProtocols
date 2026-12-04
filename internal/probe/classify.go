package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"unicode"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Causes attached to contexts, so an interrupted attempt can say which limit
// stopped it.
var (
	errConnectTimeout   = errors.New("connect timeout")
	errHandshakeTimeout = errors.New("handshake timeout")
	errResolveTimeout   = errors.New("resolution timeout")
	errTargetBudget     = errors.New("target time budget exhausted")
)

// outcome is a classified attempt result for a non-observed state.
type outcome struct {
	state  evidence.ObservationState
	code   string
	detail string
}

func (o outcome) reason() *evidence.Reason {
	return &evidence.Reason{Code: o.code, Detail: o.detail}
}

// interrupted classifies an attempt that a context stopped. ok is false when
// ctx is still live.
func interrupted(ctx context.Context, phaseTimeout outcome) (outcome, bool) {
	if ctx.Err() == nil {
		return outcome{}, false
	}
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errConnectTimeout), errors.Is(cause, errHandshakeTimeout), errors.Is(cause, errResolveTimeout):
		return phaseTimeout, true
	case errors.Is(cause, errTargetBudget):
		return outcome{evidence.StateInconclusive, "budget_exhausted", "the target's time budget ran out during the attempt"}, true
	default:
		return outcome{evidence.StateInconclusive, "canceled", "the run was canceled during the attempt"}, true
	}
}

// classifyDial maps a failed TCP connect. ctx is the connect context, still
// live (not yet released) when this is called.
func classifyDial(ctx context.Context, err error) outcome {
	if o, ok := interrupted(ctx, outcome{evidence.StateUnreachable, "connect_timeout", "no TCP connection within the connect timeout"}); ok {
		return o
	}
	switch {
	case isErrno(err, refusedErrnos):
		return outcome{evidence.StateUnreachable, "connect_refused", "connection refused"}
	case isErrno(err, unreachableErrnos):
		return outcome{evidence.StateUnreachable, "network_unreachable", detail(err)}
	case isTimeout(err):
		return outcome{evidence.StateUnreachable, "connect_timeout", detail(err)}
	}
	return outcome{evidence.StateUnreachable, "connect_failed", detail(err)}
}

// Alert descriptions as crypto/tls prints them. Peer alerts over TCP surface
// as *net.OpError{Op: "remote error"} wrapping an unexported type; the
// description string is the only exported handle. Pinned by tests against a
// real crypto/tls server.
const alertProtocolVersion = "protocol version not supported"

// classifyHandshake maps a failed handshake on an established connection.
// pinned says the profile offered exactly one version.
func classifyHandshake(ctx context.Context, err error, pinned bool) outcome {
	if o, ok := interrupted(ctx, outcome{evidence.StateInconclusive, "timeout", "no handshake result within the handshake timeout"}); ok {
		return o
	}
	var op *net.OpError
	var rh tls.RecordHeaderError
	var cv *tls.CertificateVerificationError
	switch {
	case errors.As(err, &op) && op.Op == "remote error":
		desc := strings.TrimPrefix(op.Err.Error(), "tls: ")
		if desc == alertProtocolVersion && pinned {
			// The peer refused the one version offered. Specific to this offer.
			return outcome{evidence.StateRejected, "tls_alert", "protocol_version (70)"}
		}
		return outcome{evidence.StateInconclusive, "tls_alert", sanitize(desc)}
	case errors.As(err, &rh):
		return outcome{evidence.StateInconclusive, "tls_record_error", "the peer's reply is not a TLS record"}
	case errors.As(err, &cv):
		// Not expected: discovery skips verification.
		return outcome{evidence.StateInconclusive, "capture_trust_error", detail(err)}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return outcome{evidence.StateInconclusive, "eof", "the peer closed the connection without an alert"}
	case isErrno(err, resetErrnos):
		return outcome{evidence.StateInconclusive, "connection_reset", "the peer reset or aborted the connection"}
	case isTimeout(err):
		return outcome{evidence.StateInconclusive, "timeout", detail(err)}
	}
	return outcome{evidence.StateInconclusive, "handshake_error", detail(err)}
}

func isErrno(err error, set []syscall.Errno) bool {
	for _, e := range set {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

const maxDetail = 200

// detail renders an error for the evidence record: printable, bounded.
func detail(err error) string { return sanitize(err.Error()) }

func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	if r := []rune(s); len(r) > maxDetail {
		s = string(r[:maxDetail]) + "…"
	}
	return s
}
