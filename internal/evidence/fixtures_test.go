package evidence_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"flag"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	ev "github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Fixtures are generated once and committed, because Go's certificate and key
// generation is not reproducible from a seed. Regenerate deliberately with:
//
//	go test ./internal/evidence -run TestGenerateFixtures -update
//
// then run the full suite and review the diff. Every other test reads the
// committed files. All names and addresses are reserved for documentation
// (example.test, 192.0.2.0/24, 2001:db8::/32); nothing here touches a network.

var update = flag.Bool("update", false, "regenerate committed fixtures and goldens")

const (
	fixtureEvidence   = "testdata/evidence/v1/complete.json"
	fixtureMinimal    = "testdata/evidence/v1/minimal.json"
	fixtureAssessment = "testdata/assessment/v1/all-outcomes.json"
	fixtureCBOM       = "testdata/cyclonedx/proof/complete.cdx-1.7.json"
)

var (
	t0       = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	at       = func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	fixRunID = "run:" + "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
)

func mustT(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustID(t *testing.T) func(string, error) string {
	return func(id string, err error) string {
		t.Helper()
		mustT(t, err)
		return id
	}
}

type pki struct{ root, inter, leaf *x509.Certificate }

func newPKI(t *testing.T) pki {
	mk := func(tpl *x509.Certificate, parent *x509.Certificate, pub any, signer any) *x509.Certificate {
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
		mustT(t, err)
		c, err := x509.ParseCertificate(der)
		mustT(t, err)
		return c
	}
	key := func(c elliptic.Curve) *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		mustT(t, err)
		return k
	}
	nb, na := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	rk, ik, lk := key(elliptic.P384()), key(elliptic.P256()), key(elliptic.P384())
	root := mk(&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture Root P-384", Organization: []string{"Example"}},
		NotBefore: nb, NotAfter: na, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, nil, &rk.PublicKey, rk)
	inter := mk(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Fixture Intermediate P-256", Organization: []string{"Example"}},
		NotBefore: nb, NotAfter: na, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, root, &ik.PublicKey, rk)
	leaf := mk(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "api.example.test"}, DNSNames: []string{"api.example.test"},
		NotBefore: nb, NotAfter: na, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, inter, &lk.PublicKey, ik)
	return pki{root, inter, leaf}
}

func baseRun(id string, completeness ev.Completeness) ev.Run {
	return ev.Run{
		ID: id, StartedAt: at(0), CompletedAt: at(30), Completeness: completeness,
		Scanner: ev.Scanner{Name: "test-tls-protocols", Version: "0.0.0-fixture", GoVersion: "go1.27.4", OS: "linux", Arch: "amd64",
			CryptoMode: ev.CryptoMode{FIPS140: ev.FIPS140Off}},
		Capabilities: []ev.Capability{
			{ID: "tls.version.tls1.3", Status: ev.CapabilityAvailable},
			{ID: "tls.version.tls1.2", Status: ev.CapabilityAvailable},
			{ID: "tls.version.tls1.0", Status: ev.CapabilityAvailable},
			{ID: "tls.version.ssl3.0", Status: ev.CapabilityUnavailable, Detail: "Go crypto/tls has no SSL 3.0 client"},
			{ID: "tls.group.x25519mlkem768", Status: ev.CapabilityAvailable},
		},
		Limitations: []ev.Limitation{
			{Code: "tls.peer_signature_scheme_unobservable", Detail: "crypto/tls does not expose the signature scheme the server used; it is never inferred"},
		},
	}
}

// buildComplete builds the main fixture: every observation state, a hybrid
// TLS 1.3 handshake whose presented chain contains a P-256 intermediate under a
// P-384 root that is not sent on the wire, and two trust profiles.
func buildComplete(t *testing.T, p pki) *ev.Evidence {
	id := mustID(t)
	run := baseRun(fixRunID, ev.CompletenessPartial)
	run.ConfigDigest = ev.DigestBytes([]byte("fixture configuration"))
	run.Truncations = []ev.Truncation{{Code: "budget_exhausted", Detail: "per-endpoint attempt budget reached", Omitted: 1}}
	b := ev.NewBuilder(run)

	api := id(b.AddTarget("API.Example.Test.", map[string]string{"owner": "platform"}))
	id(b.AddTarget("api.example.test", map[string]string{"owner": "platform"}))
	ipT := id(b.AddTarget("192.0.2.20", nil))
	legacy := id(b.AddTarget("legacy.example.test", nil))

	ep4 := id(b.AddEndpoint(netip.MustParseAddr("192.0.2.10"), 443))
	ep6 := id(b.AddEndpoint(netip.MustParseAddr("2001:db8::10"), 443))
	epIP := id(b.AddEndpoint(netip.MustParseAddr("192.0.2.20"), 8443))
	b.Relate(ev.RelResolvesTo, api, ep4)
	b.Relate(ev.RelResolvesTo, api, ep6)
	b.Relate(ev.RelResolvesTo, ipT, epIP)

	leaf, inter, root := id(b.AddCertificate(p.leaf)), id(b.AddCertificate(p.inter)), id(b.AddCertificate(p.root))
	b.Relate(ev.RelIssuedBy, leaf, inter)
	b.Relate(ev.RelIssuedBy, inter, root)
	mustT(t, b.AddAlgorithms("alg:kex:x25519mlkem768", "alg:kex:x25519"))

	hybridOffer := ev.TLSConfig{ServerName: "api.example.test", Versions: []ev.IANAValue{ev.Version(tls.VersionTLS13)},
		Groups: []ev.IANAValue{ev.Group(4588), ev.Group(29)}, ALPN: []string{"h2", "http/1.1"}}
	dns := id(b.AddObservation(ev.Observation{TargetID: api, Protocol: ev.ProtocolDNS, Profile: "resolve", StartedAt: at(1), CompletedAt: at(1),
		State: ev.StateObserved, DNS: &ev.DNSObservation{Name: "api.example.test", Addresses: []string{"2001:db8::10", "192.0.2.10"}}}))
	_ = dns
	id(b.AddObservation(ev.Observation{TargetID: legacy, Protocol: ev.ProtocolDNS, Profile: "resolve", StartedAt: at(1), CompletedAt: at(2),
		State: ev.StateUnreachable, Reason: &ev.Reason{Code: "dns_nxdomain", Detail: "no such host"}, DNS: &ev.DNSObservation{Name: "legacy.example.test"}}))
	hybrid := id(b.AddObservation(ev.Observation{TargetID: api, EndpointID: ep4, Protocol: ev.ProtocolTLS, Profile: "tls13-hybrid", StartedAt: at(2), CompletedAt: at(3),
		State: ev.StateObserved, Limitations: []string{"tls.peer_signature_scheme_unobservable"},
		TLS: &ev.TLSObservation{Requested: hybridOffer, Effective: &hybridOffer, Negotiated: &ev.TLSNegotiated{
			Version: ev.Version(tls.VersionTLS13), CipherSuite: ev.CipherSuite(tls.TLS_AES_128_GCM_SHA256), Group: ptr(ev.Group(4588)), ALPN: "h2",
			PeerCertificates: []string{leaf, inter}}}}))
	id(b.AddObservation(ev.Observation{TargetID: api, EndpointID: ep4, Protocol: ev.ProtocolTLS, Profile: "tls10-only", StartedAt: at(4), CompletedAt: at(4),
		State: ev.StateRejected, Reason: &ev.Reason{Code: "tls_alert", Detail: "protocol_version (70)"},
		TLS: &ev.TLSObservation{Requested: ev.TLSConfig{ServerName: "api.example.test", Versions: []ev.IANAValue{ev.Version(tls.VersionTLS10)}}}}))
	id(b.AddObservation(ev.Observation{TargetID: api, EndpointID: ep6, Protocol: ev.ProtocolTLS, Profile: "tls13-hybrid", StartedAt: at(2), CompletedAt: at(7),
		State: ev.StateUnreachable, Reason: &ev.Reason{Code: "connect_timeout", Detail: "no TCP connection within 5s"}, TLS: &ev.TLSObservation{Requested: hybridOffer}}))
	ipOffer := ev.TLSConfig{Versions: []ev.IANAValue{ev.Version(tls.VersionTLS13)}, Groups: []ev.IANAValue{ev.Group(4588), ev.Group(29)}}
	id(b.AddObservation(ev.Observation{TargetID: ipT, EndpointID: epIP, Protocol: ev.ProtocolTLS, Profile: "tls13-hybrid", StartedAt: at(8), CompletedAt: at(10),
		State: ev.StateInconclusive, Reason: &ev.Reason{Code: "eof", Detail: "connection closed after ClientHello without an alert"}, TLS: &ev.TLSObservation{Requested: ipOffer}}))
	id(b.AddObservation(ev.Observation{TargetID: ipT, EndpointID: epIP, Protocol: ev.ProtocolTLS, Profile: "ssl30-only", StartedAt: at(10), CompletedAt: at(10),
		State: ev.StateUnsupportedByScanner, Reason: &ev.Reason{Code: "scanner_unsupported", Detail: "Go crypto/tls has no SSL 3.0 client"},
		TLS: &ev.TLSObservation{Requested: ev.TLSConfig{Versions: []ev.IANAValue{ev.Version(0x0300)}}}}))
	id(b.AddObservation(ev.Observation{TargetID: ipT, EndpointID: epIP, Protocol: ev.ProtocolTLS, Profile: "tls12-compat", StartedAt: at(10), CompletedAt: at(10),
		State: ev.StateNotAttempted, Reason: &ev.Reason{Code: "budget_exhausted", Detail: "per-endpoint attempt budget reached"},
		TLS: &ev.TLSObservation{Requested: ev.TLSConfig{Versions: []ev.IANAValue{ev.Version(tls.VersionTLS12)}}}}))

	rootDigest := sha256.Sum256(p.root.Raw)
	fixRoots := id(b.AddTrustProfile(ev.TrustProfile{Kind: ev.TrustUserProvided, Name: "fixture-roots", AnchorCount: 1,
		Source: ev.TrustSource{Digest: "sha256:" + hex.EncodeToString(rootDigest[:])}}))
	retrieved := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	id(b.AddTrustProfile(ev.TrustProfile{Kind: ev.TrustReferenceDataset, Name: "synthetic-reference-dataset", Version: "fixture-1", AnchorCount: 0,
		Source: ev.TrustSource{URL: "https://example.test/roots", Commit: "0000000000000000000000000000000000000000", RetrievedAt: &retrieved,
			Digest: ev.DigestBytes([]byte("synthetic reference dataset")), License: "CC0-1.0"},
		Constraints: []string{"upstream constraints are recorded as metadata and not evaluated"},
		Limitations: []string{"not_a_browser_verifier"}}))
	id(b.AddTrustPath(ev.TrustPath{ObservationID: hybrid, TrustProfileID: fixRoots, Certificates: []string{leaf, inter, root},
		Verifier: ev.Verifier{Name: "crypto/x509", Version: "go1.27.4"}, ValidationTime: at(3), Status: ev.PathValid,
		Checks: []ev.PathCheck{{Name: "signature", Result: ev.CheckPassed}, {Name: "validity", Result: ev.CheckPassed},
			{Name: "hostname", Result: ev.CheckPassed}, {Name: "constraints", Result: ev.CheckNotChecked, Detail: "not evaluated in v1"}}}))

	e, issues, err := b.Build()
	mustT(t, err)
	if len(issues) != 0 {
		t.Fatalf("fixture has issues: %v", issues)
	}
	return e
}

func ptr[T any](v T) *T { return &v }

func buildMinimal(t *testing.T) *ev.Evidence {
	run := baseRun("run:00000000000000000000000000000001", ev.CompletenessComplete)
	e, _, err := ev.NewBuilder(run).Build()
	mustT(t, err)
	return e
}

// buildAssessment exercises every outcome against the complete fixture.
func buildAssessment(t *testing.T, e *ev.Evidence) *ev.Assessment {
	digest, err := ev.Digest(e)
	mustT(t, err)
	find := func(profile, endpoint string) ev.Observation {
		for _, o := range e.Observations {
			if o.Profile == profile && (endpoint == "" || o.EndpointID == endpoint) {
				return o
			}
		}
		t.Fatalf("no observation %s %s", profile, endpoint)
		return ev.Observation{}
	}
	hybrid := find("tls13-hybrid", ev.EndpointID(ev.TransportTCP, "192.0.2.10", 443))
	v6 := find("tls13-hybrid", ev.EndpointID(ev.TransportTCP, "2001:db8::10", 443))
	ipHybrid := find("tls13-hybrid", ev.EndpointID(ev.TransportTCP, "192.0.2.20", 8443))
	tls10, ssl3 := find("tls10-only", ""), find("ssl30-only", "")
	interID := hybrid.TLS.Negotiated.PeerCertificates[1]
	const ver = "0"
	res := []ev.Result{
		ev.NewResult(ev.Result{RuleID: "fixture.hybrid_kex", RuleVersion: ver, Subjects: []string{hybrid.EndpointID}, Outcome: ev.OutcomePass,
			Rationale: "A hybrid post-quantum group (X25519MLKEM768) was negotiated.", EvidenceRefs: []string{hybrid.ID}}),
		ev.NewResult(ev.Result{RuleID: "fixture.legacy_version", RuleVersion: ver, Subjects: []string{tls10.EndpointID}, Outcome: ev.OutcomePass,
			Rationale: "A TLS 1.0-only offer was refused with a protocol_version alert.", EvidenceRefs: []string{tls10.ID}}),
		ev.NewResult(ev.Result{RuleID: "fixture.p256_ca_key", RuleVersion: ver, Subjects: []string{hybrid.EndpointID, interID}, Outcome: ev.OutcomeFail,
			Rationale:    "The presented chain contains a CA certificate with an ECDSA P-256 key. This is exposure to an announced change; browser behaviour is not predicted.",
			EvidenceRefs: []string{hybrid.ID, interID}}),
		ev.NewResult(ev.Result{RuleID: "fixture.hybrid_kex", RuleVersion: ver, Subjects: []string{v6.EndpointID}, Outcome: ev.OutcomeIndeterminate,
			Rationale: "The endpoint was unreachable, so key exchange was not observed.", Reason: &ev.Reason{Code: "evidence_unavailable"}, EvidenceRefs: []string{v6.ID}}),
		ev.NewResult(ev.Result{RuleID: "fixture.hybrid_kex", RuleVersion: ver, Subjects: []string{ipHybrid.EndpointID}, Outcome: ev.OutcomeIndeterminate,
			Rationale: "The handshake was inconclusive.", Reason: &ev.Reason{Code: "evidence_inconclusive"}, EvidenceRefs: []string{ipHybrid.ID}}),
		ev.NewResult(ev.Result{RuleID: "fixture.ssl30", RuleVersion: ver, Subjects: []string{ssl3.EndpointID}, Outcome: ev.OutcomeNotEvaluated,
			Rationale: "The scanner cannot attempt SSL 3.0.", Reason: &ev.Reason{Code: "scanner_unsupported"}, EvidenceRefs: []string{ssl3.ID}}),
		ev.NewResult(ev.Result{RuleID: "fixture.ech", RuleVersion: ver, Subjects: []string{ipHybrid.TargetID}, Outcome: ev.OutcomeNotApplicable,
			Rationale: "Encrypted Client Hello requires a DNS name; the target is an IP address.", Reason: &ev.Reason{Code: "target_kind_ip_address"}}),
	}
	fnd := []ev.Finding{
		ev.NewFinding(ev.Finding{RuleID: "fixture.p256_ca_key", ResultIDs: []string{res[2].ID}, Subjects: res[2].Subjects, Severity: ev.SeverityHigh,
			Lifecycle: ev.LifecycleAnnounced, EffectiveDate: "2027-03-15",
			Title:       "Presented chain includes an ECDSA P-256 CA key",
			Remediation: "Obtain a chain whose CA keys are not ECDSA P-256 and verify the replacement path before the announced date."}),
		ev.NewFinding(ev.Finding{RuleID: "fixture.hybrid_kex", ResultIDs: []string{res[3].ID}, Subjects: res[3].Subjects, Severity: ev.SeverityLow,
			Lifecycle: ev.LifecycleEffective, Title: "Endpoint could not be assessed", Remediation: "Confirm reachability and authorization, then re-scan."}),
	}
	return &ev.Assessment{SchemaVersion: ev.SchemaVersion, Kind: ev.KindAssessment,
		Evidence:    ev.EvidenceRef{Digest: digest, RunID: e.Run.ID},
		Policy:      ev.PolicyRef{ID: "fixture-policy", Version: "0.0.0", Digest: ev.DigestBytes([]byte("fixture policy"))},
		EvaluatedAt: at(60), AsOf: "2026-12-04", Results: res, Findings: fnd}
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	mustT(t, os.MkdirAll(filepath.Dir(path), 0o755))
	mustT(t, os.WriteFile(path, b, 0o644))
}

func TestGenerateFixtures(t *testing.T) {
	if !*update {
		t.Skip("run with -update to regenerate committed fixtures")
	}
	e := buildComplete(t, newPKI(t))
	b, err := ev.Marshal(e)
	mustT(t, err)
	writeFile(t, fixtureEvidence, b)
	m, err := ev.Marshal(buildMinimal(t))
	mustT(t, err)
	writeFile(t, fixtureMinimal, m)
	a := buildAssessment(t, e)
	if err := ev.Err(ev.ValidateAssessment(a, e)); err != nil {
		t.Fatal(err)
	}
	ab, err := ev.MarshalAssessment(a)
	mustT(t, err)
	writeFile(t, fixtureAssessment, ab)
}
