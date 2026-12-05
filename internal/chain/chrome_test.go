package chain

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

const crsDir = "data/chrome-root-store"

// The embedded files must be exactly what update.sh recorded, so a hand edit or
// an end-of-line conversion is caught.
func TestChromeRootStoreFilesMatchProvenance(t *testing.T) {
	var prov crsProvenance
	must(t, json.Unmarshal(crsProvenanceJSON, &prov))
	want := []string{"LICENSE", "additional.pem", "root_store.pem", "root_store.textproto"}
	got := make([]string, 0, len(prov.Embedded))
	for name, digest := range prov.Embedded {
		got = append(got, name)
		data, err := os.ReadFile(filepath.Join(crsDir, name))
		must(t, err)
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != digest {
			t.Errorf("%s: sha256 %x, provenance says %s", name, sum, digest)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("embedded files %v, want %v", got, want)
	}
	// The textproto is embedded verbatim.
	if prov.Embedded["root_store.textproto"] != prov.Upstream["root_store.textproto"] {
		t.Error("root_store.textproto differs from upstream")
	}
	if !strings.Contains(prov.URL, prov.Commit) || len(prov.Commit) != 40 {
		t.Errorf("url %q does not pin commit %q", prov.URL, prov.Commit)
	}
}

func TestChromeRootStoreProfile(t *testing.T) {
	p, err := ChromeRootStore()
	must(t, err)
	m := p.Meta
	if m.Kind != evidence.TrustReferenceDataset || m.Name != ChromeRootStoreName || m.Version != "45" {
		t.Fatalf("meta %+v", m)
	}
	if m.Source.Commit != "e984fd0e35c150d73c1ae4a2752ca491cf44c00d" || m.Source.License != "BSD-3-Clause" ||
		m.Source.RetrievedAt == nil || m.Source.Digest != AnchorDigest(p.Anchors) {
		t.Fatalf("source %+v", m.Source)
	}
	// v45: 95 trust_anchors plus 15 additional_certs marked tls_trust_anchor.
	if m.AnchorCount != 110 || len(p.Anchors) != 110 {
		t.Fatalf("anchors %d/%d, want 110", m.AnchorCount, len(p.Anchors))
	}
	if !slices.IsSortedFunc(p.Anchors, func(a, b *x509.Certificate) int {
		return strings.Compare(evidence.CertificateID(a.Raw), evidence.CertificateID(b.Raw))
	}) {
		t.Error("anchors are not ordered by certificate ID")
	}
	ids := map[string]bool{}
	for _, a := range p.Anchors {
		ids[evidence.CertificateID(a.Raw)] = true
	}
	// Spot checks against the textproto: Amazon Root CA 3 (constrained root) and
	// Google Trust Services WR2 (a trusted intermediate in additional_certs).
	amazon := "cert:sha256:18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4"
	wr2 := "cert:sha256:e6fe22bf45e4f0d3b85c59e02c0f495418e1eb8d3210f788d48cd5e1cb547cd4"
	if !ids[amazon] || !ids[wr2] {
		t.Errorf("missing anchors: amazon %v, wr2 %v", ids[amazon], ids[wr2])
	}
	want := []string{
		amazon + ` trusted if one of: {sct_not_after_sec="2027-09-14T23:59:59Z", min_version="153.0.8010.0"} | {max_version_exclusive="153.0.8010.0"}`,
		wr2 + " enforce_anchor_constraints, enforce_anchor_expiry",
	}
	for _, w := range want {
		if !slices.Contains(m.Constraints, w) {
			t.Errorf("constraints lack %q", w)
		}
	}
	if !slices.IsSorted(m.Constraints) {
		t.Error("constraints are not sorted")
	}
	var constrained, enforced int
	for _, c := range m.Constraints {
		if strings.Contains(c, " trusted if one of: ") {
			constrained++
		} else {
			enforced++
		}
	}
	if constrained != 44 || enforced != 15 {
		t.Errorf("constraint entries %d/%d, want 44 constrained and 15 with enforcement flags", constrained, enforced)
	}
	if !slices.Equal(m.Limitations, crsLimitations) {
		t.Errorf("limitations %v", m.Limitations)
	}

	// Every embedded certificate is referenced; EUTL-only additional certs are
	// not anchors.
	roots, err := certsBySHA256(crsRootPEM)
	must(t, err)
	additional, err := certsBySHA256(crsAdditionalPEM)
	must(t, err)
	_, entries, err := crsEntries(mustParse(t, crsTextproto))
	must(t, err)
	refs := map[string]bool{}
	for _, e := range entries {
		refs[e.sha256] = true
		if ids["cert:sha256:"+e.sha256] != e.tlsAnchor {
			t.Errorf("%s: anchor %v, tls anchor %v", e.sha256, ids["cert:sha256:"+e.sha256], e.tlsAnchor)
		}
	}
	if len(roots) != 95 || len(additional) != 159 || len(entries) != 95+159 {
		t.Errorf("roots %d, additional %d, entries %d", len(roots), len(additional), len(entries))
	}
	for h := range roots {
		if !refs[h] {
			t.Errorf("root_store.pem has unreferenced %s", h)
		}
	}
	for h := range additional {
		if !refs[h] {
			t.Errorf("additional.pem has unreferenced %s", h)
		}
	}
}

func mustParse(t *testing.T, data []byte) []tpField {
	t.Helper()
	f, err := parseTextproto(data)
	must(t, err)
	return f
}

func TestChromeRootStoreReturnsCopies(t *testing.T) {
	a, err := ChromeRootStore()
	must(t, err)
	a.Anchors[0] = nil
	a.Meta.Constraints[0] = "changed"
	a.Meta.Limitations[0] = "changed"
	*a.Meta.Source.RetrievedAt = now
	b, err := ChromeRootStore()
	must(t, err)
	if b.Anchors[0] == nil || b.Meta.Constraints[0] == "changed" || b.Meta.Limitations[0] == "changed" || b.Meta.Source.RetrievedAt.Equal(now) {
		t.Fatal("a returned profile aliases the cached dataset")
	}
}

// The profile is usable for path building and yields valid evidence; a private
// PKI is indeterminate under it, never invalid.
func TestChromeRootStoreInEvidence(t *testing.T) {
	crs, err := ChromeRootStore()
	must(t, err)
	p := newPKI(t)
	e := addPaths(t, observed(t, "svc.test", now, p.leaf, p.inter), crs)
	if len(e.TrustProfiles) != 1 || len(e.TrustPaths) != 1 {
		t.Fatalf("profiles %d, paths %d", len(e.TrustProfiles), len(e.TrustPaths))
	}
	if got := e.TrustPaths[0].Status; got != evidence.PathIndeterminate {
		t.Fatalf("status %s, want indeterminate", got)
	}
	check(t, e.TrustPaths[0], "anchor", evidence.CheckFailed)
	if e.TrustProfiles[0].Source.RetrievedAt == nil || e.TrustProfiles[0].AnchorCount != 110 {
		t.Fatalf("profile %+v", e.TrustProfiles[0])
	}
}

func TestLoadChromeRootStoreRejects(t *testing.T) {
	pemOf := func(n *node) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: n.cert.Raw}) }
	p := newPKI(t)
	h := strings.TrimPrefix(id(p.rootA), "cert:sha256:")
	h2 := strings.TrimPrefix(id(p.inter), "cert:sha256:")
	prov := `{"url":"u","commit":"c","retrieved_at":"2026-12-05","version_major":7,"license":"BSD-3-Clause"}`
	good := "version_major: 7\ntrust_anchors { sha256_hex: \"" + h + "\" }\nadditional_certs { sha256_hex: \"" + h2 + "\" tls_trust_anchor: true }\n"
	pr, err := loadChromeRootStore([]byte(good), pemOf(p.rootA), pemOf(p.inter), []byte(prov))
	must(t, err)
	if pr.Meta.AnchorCount != 2 || pr.Meta.Version != "7" {
		t.Fatalf("meta %+v", pr.Meta)
	}
	cases := map[string]struct{ tp, prov string }{
		"version mismatch":   {strings.Replace(good, "7", "8", 1), prov},
		"unknown top field":  {good + "mtc_anchors {}\n", prov},
		"unknown anchor":     {strings.Replace(good, "}", "colour: 1 }", 1), prov},
		"inline der":         {"version_major: 7\ntrust_anchors { der: \"x\" }\n", prov},
		"missing sha":        {"version_major: 7\ntrust_anchors { crs_root_id: 1 }\n", prov},
		"bad sha":            {"version_major: 7\ntrust_anchors { sha256_hex: \"ABC\" }\n", prov},
		"repeated sha":       {"version_major: 7\ntrust_anchors { sha256_hex: \"" + h + "\" sha256_hex: \"" + h + "\" }\n", prov},
		"not in pem":         {"version_major: 7\ntrust_anchors { sha256_hex: \"" + h2 + "\" }\n", prov},
		"bad bool":           {strings.Replace(good, "tls_trust_anchor: true", "tls_trust_anchor: yes", 1), prov},
		"no version":         {"trust_anchors { sha256_hex: \"" + h + "\" }\n", prov},
		"repeated version":   {"version_major: 7\n" + good, prov},
		"scalar message":     {"version_major: 7\ntrust_anchors: 1\n", prov},
		"bad constraint sec": {"version_major: 7\ntrust_anchors { sha256_hex: \"" + h + "\" constraints { sct_not_after_sec: x } }\n", prov},
		"nested constraint":  {"version_major: 7\ntrust_anchors { sha256_hex: \"" + h + "\" constraints { a { } } }\n", prov},
		"no tls anchors":     {"version_major: 7\nadditional_certs { sha256_hex: \"" + h2 + "\" }\n", prov},
		"bad provenance":     {good, `{"url":"u","extra":1}`},
		"bad date":           {good, strings.Replace(prov, "2026-12-05", "05/12/2026", 1)},
		"incomplete":         {good, strings.Replace(prov, `"commit":"c"`, `"commit":""`, 1)},
		"syntax":             {good + "}", prov},
	}
	for name, c := range cases {
		_, err := loadChromeRootStore([]byte(c.tp), pemOf(p.rootA), pemOf(p.inter), []byte(c.prov))
		t.Logf("%s: %v", name, err)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseTextproto(t *testing.T) {
	f, err := parseTextproto([]byte("# c\na: 1 # trailing\nb: \"x\\x41\\\"y\"\nc { d: true e: { f: -2 } }\ng: {}\n"))
	must(t, err)
	if len(f) != 4 || f[0].scalar != "1" || f[1].scalar != "xA\"y" || f[2].msg[1].msg[0].scalar != "-2" || f[3].msg == nil || f[2].line != 4 {
		t.Fatalf("%+v", f)
	}
	for _, bad := range []string{"a", "a:", "a 1", "1: 2", "a: \"x", "a: \"x\ny\"", "a { b: 1", "}", "a: @", "a: \"\\q\"",
		"a{b{c{d{e{f{}}}}}}"} {
		if _, err := parseTextproto([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func FuzzParseTextproto(f *testing.F) {
	f.Add(crsTextproto[:2000])
	f.Add([]byte("a { b: \"\\x00\" c: {} }"))
	f.Fuzz(func(t *testing.T, data []byte) {
		fields, err := parseTextproto(data)
		if err == nil {
			_, _, _ = crsEntries(fields)
		}
	})
}
