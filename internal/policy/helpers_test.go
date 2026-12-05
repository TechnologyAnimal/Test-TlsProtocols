package policy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/chain"
	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

var (
	now  = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	far  = now.AddDate(1, 0, 0)
	ctx0 = Context{AsOf: now, EvaluatedAt: now.Add(time.Hour), ExpiryWarningDays: 30}
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ---- PKI ----

type node struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64

func ecKey(t *testing.T, c elliptic.Curve) crypto.Signer {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	must(t, err)
	return k
}

func rsaKey(t *testing.T, bits int) crypto.Signer {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	must(t, err)
	return k
}

// issue makes a certificate for key, signed by parent (self-signed when nil).
func issue(t *testing.T, cn string, key crypto.Signer, parent *node, ca bool, notBefore, notAfter time.Time, dns ...string) *node {
	t.Helper()
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true, IsCA: ca}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = dns
	}
	parentCert, parentKey := tmpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), parentKey)
	must(t, err)
	c, err := x509.ParseCertificate(der)
	must(t, err)
	return &node{c, key}
}

func ca(t *testing.T, cn string, key crypto.Signer, parent *node) *node {
	return issue(t, cn, key, parent, true, now.AddDate(0, 0, -30), far)
}

func leaf(t *testing.T, key crypto.Signer, parent *node) *node {
	return issue(t, "svc.test", key, parent, false, now.AddDate(0, 0, -1), now.AddDate(0, 0, 90), "svc.test")
}

func certID(n *node) string { return evidence.CertificateID(n.cert.Raw) }

// ---- evidence ----

type fx struct {
	t    *testing.T
	b    *evidence.Builder
	tid  string
	ep   string
	dflt *node // presented when a handshake names no certificates
}

func newFx(t *testing.T) *fx {
	t.Helper()
	b := evidence.NewBuilder(evidence.Run{ID: "run:0123456789abcdef0123456789abcdef", StartedAt: now.Add(-time.Hour), CompletedAt: now.Add(time.Hour),
		Scanner:      evidence.Scanner{Name: "test", Version: "0", GoVersion: "go", OS: "os", Arch: "arch", CryptoMode: evidence.CryptoMode{FIPS140: evidence.FIPS140Off}},
		Completeness: evidence.CompletenessComplete})
	f := &fx{t: t, b: b}
	f.tid, f.ep = f.target("svc.test", "192.0.2.1")
	return f
}

func (f *fx) target(name, addr string) (string, string) {
	tid, err := f.b.AddTarget(name, nil)
	must(f.t, err)
	if addr == "" {
		return tid, ""
	}
	ep, err := f.b.AddEndpoint(netip.MustParseAddr(addr), 443)
	must(f.t, err)
	f.b.Relate(evidence.RelResolvesTo, tid, ep)
	return tid, ep
}

var pinned = map[string]uint16{"ssl30": 0x0300, "tls10": 0x0301, "tls11": 0x0302, "tls12": 0x0303, "tls13": 0x0304}

func requested(profile, sni string) evidence.TLSConfig {
	c := evidence.TLSConfig{ServerName: sni}
	if v, ok := pinned[profile]; ok {
		c.Versions = []evidence.IANAValue{evidence.Version(v)}
	}
	return c
}

var seq int

// hs is an observed handshake on the default target.
type hs struct {
	profile string
	version uint16
	group   uint16 // 0 = none
	suite   uint16
	sni     string
	certs   []*node
	tid, ep string
}

func (f *fx) observed(h hs) string {
	f.t.Helper()
	if h.tid == "" {
		h.tid, h.ep = f.tid, f.ep
	}
	if h.suite == 0 {
		h.suite = 0x1301
	}
	if h.version == 0 {
		h.version = 0x0304
	}
	if len(h.certs) == 0 {
		if f.dflt == nil {
			f.dflt = leaf(f.t, ecKey(f.t, elliptic.P384()), ca(f.t, "Default Root", ecKey(f.t, elliptic.P384()), nil))
		}
		h.certs = []*node{f.dflt}
	}
	var ids []string
	for _, n := range h.certs {
		id, err := f.b.AddCertificate(n.cert)
		must(f.t, err)
		ids = append(ids, id)
	}
	n := &evidence.TLSNegotiated{Version: evidence.Version(h.version), CipherSuite: evidence.CipherSuite(h.suite), PeerCertificates: ids}
	if h.group != 0 {
		g := evidence.Group(h.group)
		n.Group = &g
		id, known := evidence.GroupAlgorithmID(h.group)
		if known {
			must(f.t, f.b.AddAlgorithms(id))
		} else {
			_, err := f.b.AddAlgorithm(evidence.Algorithm{ID: id, Name: id, Family: "unknown", Primitive: evidence.PrimitiveUnknown})
			must(f.t, err)
		}
	}
	seq++
	id, err := f.b.AddObservation(evidence.Observation{TargetID: h.tid, EndpointID: h.ep, Protocol: evidence.ProtocolTLS, Profile: h.profile,
		Sequence: seq, StartedAt: now, CompletedAt: now, State: evidence.StateObserved,
		TLS: &evidence.TLSObservation{Requested: requested(h.profile, h.sni), Negotiated: n}})
	must(f.t, err)
	return id
}

// attempt records a non-observed TLS attempt on the default target.
func (f *fx) attempt(profile string, state evidence.ObservationState, code string) string {
	f.t.Helper()
	seq++
	id, err := f.b.AddObservation(evidence.Observation{TargetID: f.tid, EndpointID: f.ep, Protocol: evidence.ProtocolTLS, Profile: profile,
		Sequence: seq, StartedAt: now, CompletedAt: now, State: state, Reason: &evidence.Reason{Code: code},
		TLS: &evidence.TLSObservation{Requested: requested(profile, "svc.test")}})
	must(f.t, err)
	return id
}

func (f *fx) build(profiles ...*chain.Profile) *evidence.Evidence {
	f.t.Helper()
	e, issues, err := f.b.Build()
	if err != nil || len(issues) > 0 {
		f.t.Fatalf("fixture: %v %v", err, issues)
	}
	if len(profiles) > 0 {
		e, issues, err = chain.AddTrustPaths(e, profiles)
		if err != nil || len(issues) > 0 {
			f.t.Fatalf("paths: %v %v", err, issues)
		}
	}
	return e
}

// chromeLike is a reference_dataset profile with the Chrome Root Store name
// over test anchors.
func chromeLike(t *testing.T, anchors ...*node) *chain.Profile {
	t.Helper()
	certs := make([]*x509.Certificate, len(anchors))
	for i, a := range anchors {
		certs[i] = a.cert
	}
	at := now.AddDate(0, 0, -1)
	return &chain.Profile{Meta: evidence.TrustProfile{Kind: evidence.TrustReferenceDataset, Name: chromeRootStoreName, Version: "test",
		Source: evidence.TrustSource{URL: "https://chromium.test/root_store", Commit: strings.Repeat("0", 40), RetrievedAt: &at,
			Digest: chain.AnchorDigest(certs), License: "BSD-3-Clause"}, AnchorCount: len(certs)}, Anchors: certs}
}

// ---- evaluation ----

func eval(t *testing.T, e *evidence.Evidence, c Context, ids ...string) *evidence.Assessment {
	t.Helper()
	rules := Rules()
	if len(ids) > 0 {
		var err error
		rules, err = Select(ids...)
		must(t, err)
	}
	a, err := Evaluate(e, rules, c)
	must(t, err)
	return a
}

func results(a *evidence.Assessment, rule string) []evidence.Result {
	var out []evidence.Result
	for _, r := range a.Results {
		if r.RuleID == rule {
			out = append(out, r)
		}
	}
	return out
}

// one returns the single result of rule, failing otherwise.
func one(t *testing.T, a *evidence.Assessment, rule string) evidence.Result {
	t.Helper()
	rs := results(a, rule)
	if len(rs) != 1 {
		t.Fatalf("%s: %d results: %+v", rule, len(rs), rs)
	}
	return rs[0]
}

func expect(t *testing.T, r evidence.Result, want evidence.Outcome, reasonCode string) {
	t.Helper()
	if r.Outcome != want {
		t.Fatalf("%s %v: outcome %s, want %s (%s)", r.RuleID, r.Subjects, r.Outcome, want, r.Rationale)
	}
	got := ""
	if r.Reason != nil {
		got = r.Reason.Code
	}
	if got != reasonCode {
		t.Fatalf("%s: reason %q, want %q (%s)", r.RuleID, got, reasonCode, r.Rationale)
	}
}

func findingFor(a *evidence.Assessment, r evidence.Result) *evidence.Finding {
	for i, f := range a.Findings {
		if slices.Contains(f.ResultIDs, r.ID) {
			return &a.Findings[i]
		}
	}
	return nil
}

func pemOf(nodes ...*node) []byte {
	var out []byte
	for _, n := range nodes {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: n.cert.Raw})...)
	}
	return out
}
