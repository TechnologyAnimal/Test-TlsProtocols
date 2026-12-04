package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func selfSigned(t *testing.T, rsaKey bool) tls.Certificate {
	t.Helper()
	var (
		priv any
		pub  any
	)
	if rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		must(t, err)
		priv, pub = k, &k.PublicKey
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		priv, pub = k, &k.PublicKey
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"svc.test", "a.test", "b.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	must(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// server is a loopback listener that counts connections and records the SNI
// of each TLS ClientHello.
type server struct {
	port    int
	accepts atomic.Int64
	mu      sync.Mutex
	snis    []string
}

func (s *server) serverNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.snis...)
}

func listen(t *testing.T, handle func(net.Conn)) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	s := &server{port: ln.Addr().(*net.TCPAddr).Port}
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			wg.Go(func() { defer c.Close(); handle(c) })
		}
	})
	return s
}

func tlsServer(t *testing.T, cfg *tls.Config) *server {
	t.Helper()
	if cfg.Certificates == nil {
		cfg.Certificates = []tls.Certificate{selfSigned(t, false)}
	}
	var s *server
	base := cfg.Clone()
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		s.mu.Lock()
		s.snis = append(s.snis, h.ServerName)
		s.mu.Unlock()
		return base, nil
	}
	s = listen(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if tc.Handshake() == nil {
			_, _ = io.Copy(io.Discard, tc) // until the client closes
		}
	})
	return s
}

// silent accepts and reads until the client closes, never answering.
func silent(t *testing.T) *server {
	return listen(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
}

// closedPort returns a loopback port with no listener.
func closedPort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// fakeResolver answers from a table. It never touches the network.
type fakeResolver struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
	errs  map[string]error
	calls []string
}

func (f *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	f.calls = append(f.calls, host)
	f.mu.Unlock()
	if err := f.errs[host]; err != nil {
		return nil, err
	}
	if a, ok := f.addrs[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f *fakeResolver) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// failResolver fails the test if called: IP targets must never be resolved,
// forward or reverse.
type failResolver struct{ t *testing.T }

func (f failResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	f.t.Error("resolver called for an IP-literal target")
	return nil, net.UnknownNetworkError("unused")
}

var evidenceSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	const path = "../../schema/v1/evidence.schema.json"
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		return nil, err
	}
	if err := c.AddResource(path, doc); err != nil {
		return nil, err
	}
	return c.Compile(path)
})

// probe runs targets and checks the result is valid evidence: Build's own
// validation, the JSON Schema, a decode round trip and no warnings.
func probe(t *testing.T, ctx context.Context, targets []Target, o Options) *evidence.Evidence {
	t.Helper()
	if o.Resolver == nil {
		o.Resolver = failResolver{t}
	}
	e, issues, err := Run(ctx, targets, o)
	if err != nil {
		t.Fatalf("Run: %v (issues %v)", err, issues)
	}
	if len(issues) > 0 {
		t.Errorf("validation warnings: %v", issues)
	}
	b, err := evidence.Marshal(e)
	must(t, err)
	s, err := evidenceSchema()
	must(t, err)
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	must(t, err)
	if err := s.Validate(inst); err != nil {
		t.Errorf("schema: %v", err)
	}
	back, err := evidence.DecodeEvidence(bytes.NewReader(b), 0)
	must(t, err)
	if b2, _ := evidence.Marshal(back); !bytes.Equal(b, b2) {
		t.Error("evidence does not round-trip")
	}
	return e
}

func tlsObs(e *evidence.Evidence, profile string) []evidence.Observation {
	var out []evidence.Observation
	for _, o := range e.Observations {
		if o.Protocol == evidence.ProtocolTLS && o.Profile == profile {
			out = append(out, o)
		}
	}
	return out
}

func one(t *testing.T, e *evidence.Evidence, profile string) evidence.Observation {
	t.Helper()
	obs := tlsObs(e, profile)
	if len(obs) != 1 {
		t.Fatalf("profile %s: %d observations, want 1: %s", profile, len(obs), dump(e))
	}
	return obs[0]
}

func wantState(t *testing.T, o evidence.Observation, state evidence.ObservationState, codes ...string) {
	t.Helper()
	if o.State != state {
		t.Errorf("%s: state %s (%+v), want %s", o.Profile, o.State, o.Reason, state)
		return
	}
	if len(codes) == 0 {
		return
	}
	for _, c := range codes {
		if o.Reason != nil && o.Reason.Code == c {
			return
		}
	}
	t.Errorf("%s: reason %+v, want one of %v", o.Profile, o.Reason, codes)
}

func dump(e *evidence.Evidence) string {
	b, _ := json.MarshalIndent(e.Observations, "", " ")
	return string(b)
}

// readHello consumes the client's first flight.
func readHello(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Read(make([]byte, 64<<10))
	_ = c.SetReadDeadline(time.Time{})
}

// halfClose sends FIN, then drains until the client closes, so the client
// sees a clean end of stream rather than a reset.
func halfClose(c net.Conn) {
	_ = c.(*net.TCPConn).CloseWrite()
	_, _ = io.Copy(io.Discard, c)
}
