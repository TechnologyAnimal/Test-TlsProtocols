package chain

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"go/parser"
	"go/token"
	"math/big"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type node struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var serial int64

func issue(t *testing.T, cn string, curve elliptic.Curve, key crypto.Signer, parent *node, ca bool, notAfter time.Time) *node {
	t.Helper()
	if key == nil {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		must(t, err)
		key = k
	}
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: notAfter, BasicConstraintsValid: true, IsCA: ca}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"svc.test"}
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

type pki struct {
	rootA, rootB, inter, interCross, leaf *node
}

// newPKI: a P-384 leaf under a P-256 intermediate under a P-384 root (rootA),
// plus the same intermediate (same subject and key) cross-signed by a P-256
// root (rootB).
func newPKI(t *testing.T) pki {
	far := now.Add(365 * 24 * time.Hour)
	var p pki
	p.rootA = issue(t, "Root A P-384", elliptic.P384(), nil, nil, true, far)
	p.rootB = issue(t, "Root B P-256", elliptic.P256(), nil, nil, true, far)
	p.inter = issue(t, "Intermediate P-256", elliptic.P256(), nil, p.rootA, true, far)
	p.interCross = issue(t, "Intermediate P-256", nil, p.inter.key, p.rootB, true, far)
	p.leaf = issue(t, "svc.test", elliptic.P384(), nil, p.inter, false, now.Add(30*24*time.Hour))
	return p
}

// observed builds evidence with one observed handshake that presented certs.
func observed(t *testing.T, sni string, at time.Time, presented ...*node) *evidence.Evidence {
	t.Helper()
	b := evidence.NewBuilder(evidence.Run{ID: "run:0123456789abcdef0123456789abcdef", StartedAt: at.Add(-time.Second), CompletedAt: at.Add(time.Second),
		Scanner:      evidence.Scanner{Name: "test", Version: "0", GoVersion: "go", OS: "os", Arch: "arch", CryptoMode: evidence.CryptoMode{FIPS140: evidence.FIPS140Off}},
		Completeness: evidence.CompletenessComplete})
	tid, err := b.AddTarget("svc.test", nil)
	must(t, err)
	ep, err := b.AddEndpoint(netip.MustParseAddr("192.0.2.1"), 443)
	must(t, err)
	var ids []string
	for _, n := range presented {
		id, err := b.AddCertificate(n.cert)
		must(t, err)
		ids = append(ids, id)
	}
	_, err = b.AddObservation(evidence.Observation{TargetID: tid, EndpointID: ep, Protocol: evidence.ProtocolTLS, Profile: "tls13",
		StartedAt: at, CompletedAt: at, State: evidence.StateObserved,
		TLS: &evidence.TLSObservation{Requested: evidence.TLSConfig{ServerName: sni}, Negotiated: &evidence.TLSNegotiated{
			Version: evidence.Version(0x0304), CipherSuite: evidence.CipherSuite(0x1301), PeerCertificates: ids}}})
	must(t, err)
	e, issues, err := b.Build()
	if err != nil || len(issues) > 0 {
		t.Fatalf("fixture: %v %v", err, issues)
	}
	return e
}

func profile(t *testing.T, name string, anchors ...*node) *Profile {
	t.Helper()
	var buf bytes.Buffer
	for _, a := range anchors {
		must(t, pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}))
	}
	p, err := UserProvided(name, buf.Bytes())
	must(t, err)
	return p
}

func addPaths(t *testing.T, e *evidence.Evidence, ps ...*Profile) *evidence.Evidence {
	t.Helper()
	before, _ := evidence.Marshal(e)
	out, issues, err := AddTrustPaths(e, ps)
	if err != nil || len(issues) > 0 {
		t.Fatalf("AddTrustPaths: %v %v", err, issues)
	}
	if after, _ := evidence.Marshal(e); !bytes.Equal(before, after) {
		t.Fatal("AddTrustPaths mutated its input")
	}
	return out
}

func id(n *node) string { return evidence.CertificateID(n.cert.Raw) }

func check(t *testing.T, p evidence.TrustPath, name string, want evidence.CheckResult) {
	t.Helper()
	for _, c := range p.Checks {
		if c.Name == name {
			if c.Result != want {
				t.Errorf("check %s = %s (%s), want %s", name, c.Result, c.Detail, want)
			}
			return
		}
	}
	t.Errorf("check %s missing: %+v", name, p.Checks)
}

func TestValidPathIncludesAnchorNotPresented(t *testing.T) {
	p := newPKI(t)
	e := addPaths(t, observed(t, "svc.test", now, p.leaf, p.inter), profile(t, "roots", p.rootA))
	if len(e.TrustPaths) != 1 {
		t.Fatalf("%d paths", len(e.TrustPaths))
	}
	tp := e.TrustPaths[0]
	if tp.Status != evidence.PathValid || !slices.Equal(tp.Certificates, []string{id(p.leaf), id(p.inter), id(p.rootA)}) {
		t.Errorf("path %+v", tp)
	}
	for _, c := range []string{"signature", "validity", "constraints", "hostname"} {
		check(t, tp, c, evidence.CheckPassed)
	}
	if !slices.Contains(tp.Limitations, "not_a_browser_verifier") || !tp.ValidationTime.Equal(now) {
		t.Errorf("limitations %v, validation time %v", tp.Limitations, tp.ValidationTime)
	}
	// The anchor was not presented but is now an asset, with its key.
	if len(e.Certificates) != 3 || len(e.Keys) != 3 {
		t.Errorf("%d certificates, %d keys", len(e.Certificates), len(e.Keys))
	}
	rels := map[evidence.Relationship]bool{}
	for _, r := range e.Relationships {
		rels[r] = true
	}
	for _, r := range [][2]string{{id(p.leaf), id(p.inter)}, {id(p.inter), id(p.rootA)}} {
		if !rels[evidence.Relationship{Type: evidence.RelIssuedBy, From: r[0], To: r[1]}] {
			t.Errorf("missing issued_by %v", r)
		}
	}
	if len(e.TrustProfiles) != 1 || e.TrustProfiles[0].Kind != evidence.TrustUserProvided || e.TrustProfiles[0].AnchorCount != 1 {
		t.Errorf("profiles %+v", e.TrustProfiles)
	}
}

func TestCrossSignedPathsReportedSeparately(t *testing.T) {
	p := newPKI(t)
	e := addPaths(t, observed(t, "svc.test", now, p.leaf, p.inter, p.interCross), profile(t, "both", p.rootA, p.rootB))
	if len(e.TrustPaths) != 2 {
		t.Fatalf("%d paths, want 2", len(e.TrustPaths))
	}
	anchors := []string{}
	for _, tp := range e.TrustPaths {
		if tp.Status != evidence.PathValid || len(tp.Certificates) != 3 {
			t.Errorf("path %+v", tp)
		}
		anchors = append(anchors, tp.Certificates[2])
	}
	slices.Sort(anchors)
	want := []string{id(p.rootA), id(p.rootB)}
	slices.Sort(want)
	if !slices.Equal(anchors, want) {
		t.Errorf("anchors %v, want %v", anchors, want)
	}
}

func TestPathsWithoutAChainAreNotValid(t *testing.T) {
	p := newPKI(t)
	t.Run("missing intermediate is indeterminate", func(t *testing.T) {
		e := addPaths(t, observed(t, "svc.test", now, p.leaf), profile(t, "roots", p.rootA))
		tp := e.TrustPaths[0]
		if tp.Status != evidence.PathIndeterminate || !slices.Equal(tp.Certificates, []string{id(p.leaf)}) || !slices.Contains(tp.Limitations, "path_not_constructed") {
			t.Errorf("path %+v", tp)
		}
		check(t, tp, "anchor", evidence.CheckFailed)
	})
	t.Run("unrelated profile is indeterminate", func(t *testing.T) {
		other := issue(t, "Other root", elliptic.P384(), nil, nil, true, now.Add(time.Hour))
		e := addPaths(t, observed(t, "svc.test", now, p.leaf, p.inter), profile(t, "other", other))
		if e.TrustPaths[0].Status != evidence.PathIndeterminate {
			t.Errorf("path %+v", e.TrustPaths[0])
		}
	})
	t.Run("expired leaf is invalid", func(t *testing.T) {
		e := addPaths(t, observed(t, "svc.test", now.Add(60*24*time.Hour), p.leaf, p.inter), profile(t, "roots", p.rootA))
		tp := e.TrustPaths[0]
		if tp.Status != evidence.PathInvalid {
			t.Errorf("path %+v", tp)
		}
		check(t, tp, "validity", evidence.CheckFailed)
	})
	t.Run("hostname mismatch is invalid; no SNI is not checked", func(t *testing.T) {
		e := addPaths(t, observed(t, "other.test", now, p.leaf, p.inter), profile(t, "roots", p.rootA))
		if tp := e.TrustPaths[0]; tp.Status != evidence.PathInvalid || len(tp.Certificates) != 3 {
			t.Errorf("path %+v", tp)
		}
		check(t, e.TrustPaths[0], "hostname", evidence.CheckFailed)
		e = addPaths(t, observed(t, "", now, p.leaf, p.inter), profile(t, "roots", p.rootA))
		if e.TrustPaths[0].Status != evidence.PathValid {
			t.Errorf("path %+v", e.TrustPaths[0])
		}
		check(t, e.TrustPaths[0], "hostname", evidence.CheckNotChecked)
	})
}

func TestOnePathSetPerProfileAndDeterministic(t *testing.T) {
	p := newPKI(t)
	e := observed(t, "svc.test", now, p.leaf, p.inter)
	ps := []*Profile{profile(t, "a", p.rootA), profile(t, "b", p.rootB)}
	out1, _, err := AddTrustPaths(e, ps)
	must(t, err)
	out2, _, err := AddTrustPaths(e, ps)
	must(t, err)
	b1, _ := evidence.Marshal(out1)
	b2, _ := evidence.Marshal(out2)
	if !bytes.Equal(b1, b2) {
		t.Error("not deterministic")
	}
	statuses := map[string]evidence.PathStatus{}
	names := map[string]string{}
	for _, tp := range out1.TrustProfiles {
		names[tp.ID] = tp.Name
	}
	for _, tp := range out1.TrustPaths {
		statuses[names[tp.TrustProfileID]] = tp.Status
	}
	// Profile b holds rootB, but only the rootA-signed intermediate was presented.
	if statuses["a"] != evidence.PathValid || statuses["b"] != evidence.PathIndeterminate {
		t.Errorf("statuses %v", statuses)
	}
}

func TestParsePEMAndDigest(t *testing.T) {
	p := newPKI(t)
	enc := func(ns ...*node) []byte {
		var buf bytes.Buffer
		for _, n := range ns {
			buf.WriteString("# comment between blocks\n")
			must(t, pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: n.cert.Raw}))
		}
		return buf.Bytes()
	}
	a, err := ParsePEM(enc(p.rootA, p.rootB, p.rootA))
	must(t, err)
	b, err := ParsePEM(enc(p.rootB, p.rootA))
	must(t, err)
	if len(a) != 2 || AnchorDigest(a) != AnchorDigest(b) {
		t.Errorf("dedup/order: %d anchors, digests %s vs %s", len(a), AnchorDigest(a), AnchorDigest(b))
	}
	if AnchorDigest(a) == AnchorDigest(a[:1]) {
		t.Error("digest ignores content")
	}
	var key bytes.Buffer
	must(t, pem.Encode(&key, &pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))
	for name, in := range map[string][]byte{"empty": nil, "no blocks": []byte("text"), "key block": key.Bytes(),
		"bad DER": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0}})} {
		if _, err := ParsePEM(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := UserProvided(" ", enc(p.rootA)); err == nil {
		t.Error("unnamed profile accepted")
	}
}

// TestBoundaries: path construction never touches the network or the host
// trust store, and depends only on evidence.
func TestBoundaries(t *testing.T) {
	src, err := os.ReadFile("chain.go")
	must(t, err)
	f, err := parser.ParseFile(token.NewFileSet(), "chain.go", src, parser.ImportsOnly)
	must(t, err)
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if path == "net" || strings.HasPrefix(path, "net/") || path == "os" || path == "os/exec" || path == "reflect" || path == "unsafe" ||
			(strings.Contains(path, "/internal/") && !strings.HasSuffix(path, "/internal/evidence")) {
			t.Errorf("chain.go imports %s", path)
		}
	}
	if bytes.Contains(src, []byte("SystemCertPool")) {
		t.Error("chain.go uses the system trust store; system profiles need an enumerable source")
	}
}
