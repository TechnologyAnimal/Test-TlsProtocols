package probe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// ErrInvalidTarget reports a target specification that cannot be probed.
var ErrInvalidTarget = errors.New("probe: invalid target")

// Target is one operator-supplied endpoint specification.
type Target struct {
	// Host is a DNS name or an IP literal, as the operator gave it.
	Host string
	// Port is the TCP port, 1–65535.
	Port int
	// ServerName is the SNI to send. Empty means: the DNS name for a name
	// target, and no SNI for an IP target. It is never taken from reverse DNS.
	ServerName string
	// Labels are copied to the evidence target.
	Labels map[string]string
}

var rePort = regexp.MustCompile(`^[0-9]{1,5}$`)

// ParseTarget parses "host", "host:port", "[ipv6]:port", "[ipv6]" or a bare
// IPv6 literal. defaultPort applies when the input has no port. URLs are not
// accepted. The result is validated.
func ParseTarget(s string, defaultPort int) (Target, error) {
	in := strings.TrimSpace(s)
	if in == "" {
		return Target{}, fmt.Errorf("%w: empty", ErrInvalidTarget)
	}
	if strings.Contains(in, "://") || strings.ContainsAny(in, "/?#@ \t") {
		return Target{}, fmt.Errorf("%w: %q: give host[:port], not a URL", ErrInvalidTarget, s)
	}
	host, portStr := in, ""
	switch {
	case isIPLiteral(in):
		// A bare IP literal, including unbracketed IPv6.
	case strings.HasPrefix(in, "[") && strings.HasSuffix(in, "]"):
		host = in[1 : len(in)-1]
		if !isIPLiteral(host) || !strings.Contains(host, ":") {
			return Target{}, fmt.Errorf("%w: %q: brackets are only for IPv6 literals", ErrInvalidTarget, s)
		}
	case strings.Contains(in, ":"):
		h, p, err := net.SplitHostPort(in)
		if err != nil {
			return Target{}, fmt.Errorf("%w: %q: %v", ErrInvalidTarget, s, err)
		}
		if strings.HasPrefix(in, "[") && (!isIPLiteral(h) || !strings.Contains(h, ":")) {
			return Target{}, fmt.Errorf("%w: %q: brackets are only for IPv6 literals", ErrInvalidTarget, s)
		}
		if strings.Contains(h, ":") && !strings.HasPrefix(in, "[") {
			return Target{}, fmt.Errorf("%w: %q: bracket an IPv6 literal that has a port", ErrInvalidTarget, s)
		}
		if p == "" {
			return Target{}, fmt.Errorf("%w: %q: empty port", ErrInvalidTarget, s)
		}
		host, portStr = h, p
	}
	port := defaultPort
	if portStr != "" {
		if !rePort.MatchString(portStr) {
			return Target{}, fmt.Errorf("%w: %q: port %q is not a decimal number", ErrInvalidTarget, s, portStr)
		}
		port, _ = strconv.Atoi(portStr) // at most 5 digits: cannot overflow
	}
	t := Target{Host: host, Port: port}
	if _, err := t.normalize(); err != nil {
		return Target{}, err
	}
	return t, nil
}

func isIPLiteral(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// prepared is a validated target in normalized form.
type prepared struct {
	Target
	kind evidence.TargetKind
	name string // evidence.NormalizeTargetName form
	sni  string // normalized SNI; "" sends none
	seq  int    // distinguishes targets with the same name and port but different SNI
}

func (t Target) normalize() (prepared, error) {
	kind, name, err := evidence.NormalizeTargetName(t.Host)
	if err != nil {
		return prepared{}, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	if t.Port < 1 || t.Port > 65535 {
		return prepared{}, fmt.Errorf("%w: %q: port %d is outside 1–65535", ErrInvalidTarget, t.Host, t.Port)
	}
	p := prepared{Target: t, kind: kind, name: name}
	switch {
	case t.ServerName != "":
		k, sni, err := evidence.NormalizeTargetName(t.ServerName)
		if err != nil || k != evidence.TargetDNSName {
			return prepared{}, fmt.Errorf("%w: server name %q must be a DNS name (RFC 6066 forbids IP literals in SNI)", ErrInvalidTarget, t.ServerName)
		}
		p.sni = sni
	case kind == evidence.TargetDNSName:
		p.sni = name
	}
	return p, nil
}
