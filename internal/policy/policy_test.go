package policy

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"crypto/mldsa"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/chain"
	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

const (
	x25519         = 29
	secp256r1      = 23
	x25519MLKEM768 = 4588
)

func TestRegistry(t *testing.T) {
	all := Rules()
	if len(all) != 9 {
		t.Fatalf("%d rules", len(all))
	}
	semver := regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	date := regexp.MustCompile(`^\d{4}-\d{2}(-\d{2})?$`)
	for _, r := range all {
		if !semver.MatchString(r.Version) || r.Title == "" || r.Remediation == "" || r.Requires == "" || len(r.Sources) == 0 {
			t.Errorf("%s: incomplete metadata", r.ID)
		}
		for _, s := range r.Sources {
			if !strings.HasPrefix(s.URL, "https://") || !date.MatchString(s.Date) || s.Title == "" {
				t.Errorf("%s: bad source %+v", r.ID, s)
			}
		}
		if r.Lifecycle == evidence.LifecycleAnnounced {
			if _, err := time.Parse(dateLayout, r.EffectiveDate); err != nil {
				t.Errorf("%s: announced without a date", r.ID)
			}
		}
		for _, banned := range []string{"compliant", "FIPS-validated", "will reject", "will fail"} {
			if strings.Contains(r.Title+r.Remediation, banned) && !strings.Contains(r.Remediation, `"CNSA 1.0 compliant"`) {
				t.Errorf("%s: wording %q", r.ID, banned)
			}
		}
	}
	var def []string
	for _, r := range DefaultRules() {
		def = append(def, r.ID)
	}
	if slices.Contains(def, "TLS13-SUPPORT-001") || slices.Contains(def, "IR8547-ALG-001") || len(def) != 7 {
		t.Errorf("default rules %v", def)
	}
	if _, err := Select("NOPE-001"); err == nil {
		t.Error("unknown rule accepted")
	}
	if chromeRootStoreName != chain.ChromeRootStoreName {
		t.Error("Chrome Root Store name differs from internal/chain")
	}
	// Copies: callers cannot change the registry.
	all[0].Sources[0].URL = "x"
	if Rules()[0].Sources[0].URL == "x" {
		t.Error("Rules aliases the registry")
	}
}

// Fixture: P-256 intermediate, P-384 leaf, RSA root → CA exposure despite the
// leaf curve (testing.md).
func TestP256IntermediateDespiteLeafCurve(t *testing.T) {
	root := ca(t, "Root RSA", rsaKey(t, 2048), nil)
	inter := ca(t, "Inter P-256", ecKey(t, elliptic.P256()), root)
	lf := leaf(t, ecKey(t, elliptic.P384()), inter)
	f := newFx(t)
	f.observed(hs{profile: "default", group: x25519MLKEM768, sni: "svc.test", certs: []*node{lf, inter}})
	a := eval(t, f.build(chromeLike(t, root)), ctx0, "CHROME-P256-CA-001", "CHROME-P256-LEAF-002")
	r := one(t, a, "CHROME-P256-CA-001")
	expect(t, r, evidence.OutcomeFail, "")
	if !slices.Contains(r.Subjects, certID(inter)) || !slices.Contains(r.Subjects, certID(root)) || slices.Contains(r.Subjects, certID(lf)) {
		t.Errorf("subjects %v", r.Subjects)
	}
	if !strings.Contains(r.Rationale, "Inter P-256 (intermediate)") || !strings.Contains(r.Rationale, "not a prediction") {
		t.Errorf("rationale %q", r.Rationale)
	}
	fd := findingFor(a, r)
	if fd == nil || fd.Lifecycle != evidence.LifecycleAnnounced || fd.EffectiveDate != "2027-03-15" || fd.Severity != evidence.SeverityHigh {
		t.Fatalf("finding %+v", fd)
	}
	expect(t, one(t, a, "CHROME-P256-LEAF-002"), evidence.OutcomePass, "")

	// Still announced after the date: an intent is not confirmed by a date.
	c := ctx0
	c.AsOf = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	a = eval(t, f.build(chromeLike(t, root)), c, "CHROME-P256-CA-001")
	if fd := findingFor(a, one(t, a, "CHROME-P256-CA-001")); fd.Lifecycle != evidence.LifecycleAnnounced {
		t.Errorf("lifecycle %s", fd.Lifecycle)
	}
}

// Fixture: P-256 root not on the wire, root in the profile → affected path.
func TestP256AnchorNotPresented(t *testing.T) {
	root := ca(t, "Root P-256", ecKey(t, elliptic.P256()), nil)
	inter := ca(t, "Inter P-384", ecKey(t, elliptic.P384()), root)
	lf := leaf(t, ecKey(t, elliptic.P384()), inter)
	f := newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{lf, inter}})
	r := one(t, eval(t, f.build(chromeLike(t, root)), ctx0, "CHROME-P256-CA-001"), "CHROME-P256-CA-001")
	expect(t, r, evidence.OutcomeFail, "")
	if !strings.Contains(r.Rationale, "Root P-256 (anchor)") {
		t.Errorf("rationale %q", r.Rationale)
	}
}

// Fixture: P-256 leaf only; P-384/RSA CAs → advisory leaf result, CA pass.
func TestP256LeafOnly(t *testing.T) {
	root := ca(t, "Root RSA", rsaKey(t, 2048), nil)
	inter := ca(t, "Inter P-384", ecKey(t, elliptic.P384()), root)
	lf := leaf(t, ecKey(t, elliptic.P256()), inter)
	f := newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{lf, inter}})
	a := eval(t, f.build(chromeLike(t, root)), ctx0, "CHROME-P256-CA-001", "CHROME-P256-LEAF-002")
	expect(t, one(t, a, "CHROME-P256-CA-001"), evidence.OutcomePass, "")
	r := one(t, a, "CHROME-P256-LEAF-002")
	expect(t, r, evidence.OutcomeFail, "")
	if fd := findingFor(a, r); fd.Severity != evidence.SeverityInfo || strings.Contains(r.Rationale, "will") {
		t.Errorf("leaf finding %+v / %q", fd, r.Rationale)
	}
}

// Fixture: cross-signed affected and unaffected paths → separate verdicts.
func TestCrossSignedPathsSeparate(t *testing.T) {
	rootA := ca(t, "Root A P-384", ecKey(t, elliptic.P384()), nil)
	rootB := ca(t, "Root B P-256", ecKey(t, elliptic.P256()), nil)
	ik := ecKey(t, elliptic.P384())
	inter := ca(t, "Inter P-384", ik, rootA)
	cross := ca(t, "Inter P-384", ik, rootB)
	lf := leaf(t, ecKey(t, elliptic.P384()), inter)
	f := newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{lf, inter, cross}})
	rs := results(eval(t, f.build(chromeLike(t, rootA, rootB)), ctx0, "CHROME-P256-CA-001"), "CHROME-P256-CA-001")
	var outcomes []evidence.Outcome
	for _, r := range rs {
		outcomes = append(outcomes, r.Outcome)
	}
	slices.Sort(outcomes)
	if !slices.Equal(outcomes, []evidence.Outcome{evidence.OutcomeFail, evidence.OutcomePass}) {
		t.Fatalf("outcomes %v", outcomes)
	}
}

// Fixture: missing intermediate → indeterminate, never pass; private PKI with
// a complete chain → not_applicable; incomplete private chain → indeterminate.
func TestChromeIncompleteAndUnrelated(t *testing.T) {
	root := ca(t, "Root P-384", ecKey(t, elliptic.P384()), nil)
	inter := ca(t, "Inter P-384", ecKey(t, elliptic.P384()), root)
	lf := leaf(t, ecKey(t, elliptic.P384()), inter)
	crs := chromeLike(t, root)

	f := newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{lf}})
	a := eval(t, f.build(crs), ctx0, "CHROME-P256-CA-001", "CERT-TRUST-001")
	expect(t, one(t, a, "CHROME-P256-CA-001"), evidence.OutcomeIndeterminate, "path_incomplete")
	expect(t, one(t, a, "CERT-TRUST-001"), evidence.OutcomeIndeterminate, "path_incomplete")

	privRoot := ca(t, "Private Root", ecKey(t, elliptic.P256()), nil)
	privInter := ca(t, "Private Inter", ecKey(t, elliptic.P256()), privRoot)
	privLeaf := leaf(t, ecKey(t, elliptic.P256()), privInter)
	f = newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{privLeaf, privInter, privRoot}})
	expect(t, one(t, eval(t, f.build(crs), ctx0, "CHROME-P256-CA-001"), "CHROME-P256-CA-001"), evidence.OutcomeNotApplicable, "no_dataset_path")

	f = newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{privLeaf, privInter}})
	expect(t, one(t, eval(t, f.build(crs), ctx0, "CHROME-P256-CA-001"), "CHROME-P256-CA-001"), evidence.OutcomeIndeterminate, "path_incomplete")

	// With the real embedded dataset, too.
	real, err := chain.ChromeRootStore()
	must(t, err)
	f = newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{privLeaf, privInter, privRoot}})
	expect(t, one(t, eval(t, f.build(real), ctx0, "CHROME-P256-CA-001"), "CHROME-P256-CA-001"), evidence.OutcomeNotApplicable, "no_dataset_path")

	// No Chrome profile at all.
	f = newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{lf, inter}})
	user, err := chain.UserProvided("corp", pemOf(root))
	must(t, err)
	a = eval(t, f.build(user), ctx0, "CHROME-P256-CA-001", "CERT-TRUST-001")
	expect(t, one(t, a, "CHROME-P256-CA-001"), evidence.OutcomeNotEvaluated, "chrome_profile_absent")
	expect(t, one(t, a, "CERT-TRUST-001"), evidence.OutcomePass, "")
}

func TestCertTrust(t *testing.T) {
	root := ca(t, "Root", ecKey(t, elliptic.P384()), nil)
	inter := ca(t, "Inter", ecKey(t, elliptic.P384()), root)
	lf := leaf(t, ecKey(t, elliptic.P384()), inter)
	f := newFx(t)
	f.observed(hs{profile: "default", sni: "other.test", certs: []*node{lf, inter}})
	e := f.build(chromeLike(t, root))
	r := one(t, eval(t, e, ctx0, "CERT-TRUST-001"), "CERT-TRUST-001")
	expect(t, r, evidence.OutcomeFail, "")
	if !strings.Contains(r.Rationale, "hostname") || !strings.Contains(r.Rationale, `"Chrome Root Store" (reference_dataset)`) {
		t.Errorf("rationale %q", r.Rationale)
	}
	// No paths computed → not evaluated, never pass.
	f = newFx(t)
	f.observed(hs{profile: "default", sni: "svc.test", certs: []*node{lf, inter}})
	e = f.build()
	expect(t, one(t, eval(t, e, ctx0, "CERT-TRUST-001"), "CERT-TRUST-001"), evidence.OutcomeNotEvaluated, "no_trust_profile")
	// Selecting a profile that is not in the evidence is an error.
	c := ctx0
	c.TrustProfiles = []string{"tp:00000000000000000000000000000000"}
	if _, err := Evaluate(e, DefaultRules(), c); !errors.Is(err, ErrInvalidContext) {
		t.Errorf("err %v", err)
	}
}

func TestTLSLegacy(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(f *fx)
		want   evidence.Outcome
		reason string
	}{
		{"TLS 1.0 accepted", func(f *fx) {
			f.observed(hs{profile: "tls10", version: 0x0301, suite: 0xc013, group: secp256r1})
			f.attempt("tls11", evidence.StateRejected, "tls_alert")
		}, evidence.OutcomeFail, ""},
		{"both refused", func(f *fx) {
			f.attempt("tls10", evidence.StateRejected, "tls_alert")
			f.attempt("tls11", evidence.StateRejected, "tls_alert")
		}, evidence.OutcomePass, ""},
		{"FIPS scanner", func(f *fx) {
			f.attempt("tls10", evidence.StateUnsupportedByScanner, "fips_mode_excluded")
			f.attempt("tls11", evidence.StateUnsupportedByScanner, "fips_mode_excluded")
		}, evidence.OutcomeNotEvaluated, "scanner_could_not_test"},
		{"generic alert", func(f *fx) {
			f.attempt("tls10", evidence.StateInconclusive, "tls_alert")
			f.attempt("tls11", evidence.StateRejected, "tls_alert")
		}, evidence.OutcomeIndeterminate, "evidence_inconclusive"},
		{"profiles not run", func(f *fx) {
			f.observed(hs{profile: "default"})
		}, evidence.OutcomeNotEvaluated, "profile_not_run"},
		{"one profile not run", func(f *fx) {
			f.attempt("tls10", evidence.StateRejected, "tls_alert")
		}, evidence.OutcomeNotEvaluated, "profile_not_run"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			c.setup(f)
			expect(t, one(t, eval(t, f.build(), ctx0, "TLS-LEGACY-001"), "TLS-LEGACY-001"), c.want, c.reason)
		})
	}
}

func TestTLS13Support(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(f *fx)
		want   evidence.Outcome
		reason string
	}{
		{"observed", func(f *fx) { f.observed(hs{profile: "default"}) }, evidence.OutcomePass, ""},
		{"refused", func(f *fx) {
			f.observed(hs{profile: "default", version: 0x0303, suite: 0xc02f, group: x25519})
			f.attempt("tls13", evidence.StateRejected, "tls_alert")
		}, evidence.OutcomeFail, ""},
		{"inconclusive", func(f *fx) { f.attempt("tls13", evidence.StateInconclusive, "timeout") }, evidence.OutcomeIndeterminate, "evidence_inconclusive"},
		{"unreachable", func(f *fx) { f.attempt("tls13", evidence.StateUnreachable, "connect_refused") }, evidence.OutcomeIndeterminate, "evidence_inconclusive"},
		{"not attempted", func(f *fx) { f.attempt("tls13", evidence.StateNotAttempted, "canceled") }, evidence.OutcomeNotEvaluated, "not_attempted"},
		{"not run", func(f *fx) { f.attempt("tls12", evidence.StateInconclusive, "eof") }, evidence.OutcomeNotEvaluated, "profile_not_run"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			c.setup(f)
			expect(t, one(t, eval(t, f.build(), ctx0, "TLS13-SUPPORT-001"), "TLS13-SUPPORT-001"), c.want, c.reason)
		})
	}
	// Announced until 2030-01-02, effective from that date.
	f := newFx(t)
	f.attempt("tls13", evidence.StateRejected, "tls_alert")
	e := f.build()
	for asOf, want := range map[string]evidence.Lifecycle{"2030-01-01": evidence.LifecycleAnnounced, "2030-01-02": evidence.LifecycleEffective} {
		c := ctx0
		c.AsOf, _ = time.Parse(dateLayout, asOf)
		a := eval(t, e, c, "TLS13-SUPPORT-001")
		if fd := findingFor(a, one(t, a, "TLS13-SUPPORT-001")); fd.Lifecycle != want || fd.EffectiveDate != "2030-01-02" {
			t.Errorf("%s: %+v", asOf, fd)
		}
	}
}

func TestPQCKex(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(f *fx)
		want   evidence.Outcome
		reason string
	}{
		{"hybrid", func(f *fx) {
			f.observed(hs{profile: "default", group: x25519MLKEM768})
			f.observed(hs{profile: "tls12", version: 0x0303, suite: 0xc02f, group: x25519})
		}, evidence.OutcomePass, ""},
		{"classical", func(f *fx) { f.observed(hs{profile: "default", group: x25519}) }, evidence.OutcomeFail, ""},
		{"rsa transport", func(f *fx) { f.observed(hs{profile: "tls12", version: 0x0303, suite: 0x009c}) }, evidence.OutcomeFail, ""},
		{"unknown group", func(f *fx) { f.observed(hs{profile: "default", group: 0x6399}) }, evidence.OutcomeIndeterminate, "algorithm_unknown"},
		{"timeout", func(f *fx) { f.attempt("default", evidence.StateInconclusive, "timeout") }, evidence.OutcomeIndeterminate, "evidence_unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			c.setup(f)
			r := one(t, eval(t, f.build(), ctx0, "PQC-KEX-001"), "PQC-KEX-001")
			expect(t, r, c.want, c.reason)
			if c.want == evidence.OutcomeFail && !strings.Contains(r.Rationale, "does not show that the server lacks hybrid support") {
				t.Errorf("rationale %q", r.Rationale)
			}
		})
	}
}

func TestCertExpiry(t *testing.T) {
	root := ca(t, "Root", ecKey(t, elliptic.P384()), nil)
	day := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		nb, na   time.Time
		want     evidence.Outcome
		severity evidence.Severity
	}{
		{"expired", day.AddDate(0, -3, 0), day.Add(-time.Second), evidence.OutcomeFail, evidence.SeverityHigh},
		{"not yet valid", day.AddDate(0, 0, 1), day.AddDate(0, 3, 0), evidence.OutcomeFail, evidence.SeverityHigh},
		{"expires during the as-of date", day.AddDate(0, -3, 0), day.Add(23 * time.Hour), evidence.OutcomeFail, evidence.SeverityLow},
		{"expires within window", day.AddDate(0, -3, 0), day.AddDate(0, 0, 10), evidence.OutcomeFail, evidence.SeverityLow},
		{"issued during the as-of date", day.Add(20 * time.Hour), day.AddDate(0, 3, 0), evidence.OutcomePass, ""},
		{"valid", day.AddDate(0, -3, 0), day.AddDate(0, 3, 0), evidence.OutcomePass, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lf := issue(t, "svc.test", ecKey(t, elliptic.P256()), root, false, c.nb, c.na, "svc.test")
			f := newFx(t)
			f.observed(hs{profile: "default", certs: []*node{lf}})
			a := eval(t, f.build(), ctx0, "CERT-EXPIRY-001")
			r := one(t, a, "CERT-EXPIRY-001")
			if r.Outcome != c.want {
				t.Fatalf("outcome %s (%s)", r.Outcome, r.Rationale)
			}
			if fd := findingFor(a, r); (fd == nil) != (c.severity == "") || (fd != nil && fd.Severity != c.severity) {
				t.Fatalf("finding %+v", fd)
			}
		})
	}
}

func TestCertName(t *testing.T) {
	root := ca(t, "Root", ecKey(t, elliptic.P384()), nil)
	lf := leaf(t, ecKey(t, elliptic.P256()), root)
	for sni, want := range map[string]evidence.Outcome{"svc.test": evidence.OutcomePass, "other.test": evidence.OutcomeFail, "": evidence.OutcomeNotEvaluated} {
		f := newFx(t)
		f.observed(hs{profile: "default", sni: sni, certs: []*node{lf}})
		r := one(t, eval(t, f.build(), ctx0, "CERT-NAME-001"), "CERT-NAME-001")
		if r.Outcome != want {
			t.Errorf("sni %q: %s (%s)", sni, r.Outcome, r.Rationale)
		}
	}
}

func TestIR8547(t *testing.T) {
	root := ca(t, "Root RSA", rsaKey(t, 2048), nil)
	weak := ca(t, "Weak RSA", rsaKey(t, 1024), root)
	lf := leaf(t, ecKey(t, elliptic.P256()), weak)
	f := newFx(t)
	f.observed(hs{profile: "default", group: x25519MLKEM768, certs: []*node{lf, weak}})
	f.observed(hs{profile: "tls12", version: 0x0303, suite: 0xc02f, group: x25519, certs: []*node{lf, weak}})
	e := f.build()
	a := eval(t, e, ctx0, "IR8547-ALG-001")
	rs := results(a, "IR8547-ALG-001")
	if len(rs) != 3 {
		t.Fatalf("%d results", len(rs))
	}
	for _, r := range rs {
		fd := findingFor(a, r)
		switch {
		case len(r.Subjects) == 2: // key establishment
			expect(t, r, evidence.OutcomeFail, "")
			if !strings.Contains(r.Rationale, "x25519 in profile tls12") || fd.EffectiveDate != "2031-01-01" || fd.Lifecycle != evidence.LifecycleAnnounced {
				t.Errorf("kex %q %+v", r.Rationale, fd)
			}
		case slices.Contains(r.Subjects, certID(weak)):
			expect(t, r, evidence.OutcomeFail, "")
			if !strings.Contains(r.Rationale, "below current minimums") || fd.Lifecycle != evidence.LifecycleEffective || fd.EffectiveDate != "" {
				t.Errorf("weak %q %+v", r.Rationale, fd)
			}
		default:
			expect(t, r, evidence.OutcomeFail, "")
			if !strings.Contains(r.Rationale, "ECDSA P-256") || !strings.Contains(r.Rationale, "not compliance") {
				t.Errorf("leaf %q", r.Rationale)
			}
		}
	}
	// Hybrid only → key establishment passes. After 2030 the finding is effective.
	f = newFx(t)
	f.observed(hs{profile: "default", group: x25519MLKEM768, certs: []*node{lf}})
	c := ctx0
	c.AsOf = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	a = eval(t, f.build(), c, "IR8547-ALG-001")
	for _, r := range results(a, "IR8547-ALG-001") {
		if len(r.Subjects) == 2 {
			expect(t, r, evidence.OutcomePass, "")
		} else if fd := findingFor(a, r); fd.Lifecycle != evidence.LifecycleEffective {
			t.Errorf("lifecycle %s", fd.Lifecycle)
		}
	}
}

// A target that never got a TLS attempt (DNS failure) is indeterminate under
// every rule, never silently absent.
func TestUnresolvedTarget(t *testing.T) {
	f := newFx(t)
	f.observed(hs{profile: "default"})
	tid, _ := f.target("gone.test", "")
	seq++
	_, err := f.b.AddObservation(evidence.Observation{TargetID: tid, Protocol: evidence.ProtocolDNS, Profile: "dns", Sequence: seq,
		StartedAt: now, CompletedAt: now, State: evidence.StateUnreachable, Reason: &evidence.Reason{Code: "dns_nxdomain"},
		DNS: &evidence.DNSObservation{Name: "gone.test"}})
	must(t, err)
	a := eval(t, f.build(), ctx0)
	for _, r := range Rules() {
		var found bool
		for _, x := range results(a, r.ID) {
			if slices.Equal(x.Subjects, []string{tid}) {
				found = true
				expect(t, x, evidence.OutcomeIndeterminate, "evidence_unavailable")
			}
		}
		if !found {
			t.Errorf("%s: no result for the unresolved target", r.ID)
		}
	}
}

// Zero false-pass negative set: when nothing was observed, no rule passes.
func TestNoPassWithoutObservation(t *testing.T) {
	root := ca(t, "Root", ecKey(t, elliptic.P384()), nil)
	f := newFx(t)
	for i, st := range []evidence.ObservationState{evidence.StateInconclusive, evidence.StateUnreachable, evidence.StateNotAttempted, evidence.StateUnsupportedByScanner} {
		f.attempt([]string{"default", "tls10", "tls11", "tls13"}[i], st, "x")
	}
	a := eval(t, f.build(chromeLike(t, root)), ctx0)
	if len(a.Results) == 0 {
		t.Fatal("no results")
	}
	for _, r := range a.Results {
		if r.Outcome == evidence.OutcomePass || r.Outcome == evidence.OutcomeFail {
			t.Errorf("%s: %s without an observed handshake (%s)", r.RuleID, r.Outcome, r.Rationale)
		}
	}
}

func TestDeterministicAndPure(t *testing.T) {
	root := ca(t, "Root RSA", rsaKey(t, 2048), nil)
	inter := ca(t, "Inter P-256", ecKey(t, elliptic.P256()), root)
	lf := leaf(t, ecKey(t, elliptic.P384()), inter)
	f := newFx(t)
	f.observed(hs{profile: "default", group: x25519, sni: "svc.test", certs: []*node{lf, inter}})
	f.attempt("tls10", evidence.StateRejected, "tls_alert")
	f.attempt("tls11", evidence.StateUnreachable, "connect_timeout")
	e := f.build(chromeLike(t, root))
	before, err := evidence.Marshal(e)
	must(t, err)
	a1, err := evidence.MarshalAssessment(eval(t, e, ctx0))
	must(t, err)
	a2, err := evidence.MarshalAssessment(eval(t, e, ctx0))
	must(t, err)
	after, err := evidence.Marshal(e)
	must(t, err)
	if !bytes.Equal(a1, a2) || !bytes.Equal(before, after) {
		t.Fatal("evaluation is not deterministic, or it modified the evidence")
	}
	// Round trip: the decoded assessment validates against the evidence.
	d, err := evidence.DecodeAssessment(bytes.NewReader(a1), 1<<20)
	must(t, err)
	if err := evidence.Err(evidence.ValidateAssessment(d, e)); err != nil {
		t.Fatal(err)
	}
	// The policy digest covers rule selection and context parameters.
	p1, p2, p3 := digestOf(t, e, Rules(), ctx0), digestOf(t, e, DefaultRules(), ctx0), digestOf(t, e, Rules(), Context{AsOf: now, EvaluatedAt: now, ExpiryWarningDays: 7})
	if p1 == p2 || p1 == p3 {
		t.Error("policy digest ignores selection or context")
	}
	// Findings derive only from fail and indeterminate results.
	byID := map[string]evidence.Result{}
	for _, r := range eval(t, e, ctx0).Results {
		byID[r.ID] = r
	}
	for _, fd := range eval(t, e, ctx0).Findings {
		for _, id := range fd.ResultIDs {
			if o := byID[id].Outcome; o != evidence.OutcomeFail && o != evidence.OutcomeIndeterminate {
				t.Errorf("finding from %s", o)
			}
		}
	}
}

func digestOf(t *testing.T, e *evidence.Evidence, rules []Rule, c Context) string {
	a, err := Evaluate(e, rules, c)
	must(t, err)
	return a.Policy.Digest
}

func TestEvaluateRejects(t *testing.T) {
	f := newFx(t)
	f.observed(hs{profile: "default"})
	e := f.build()
	if _, err := Evaluate(e, nil, ctx0); !errors.Is(err, ErrNoRules) {
		t.Errorf("no rules: %v", err)
	}
	for name, c := range map[string]Context{"no as-of": {EvaluatedAt: now}, "no time": {AsOf: now}, "window": {AsOf: now, EvaluatedAt: now, ExpiryWarningDays: -1}} {
		if _, err := Evaluate(e, Rules(), c); !errors.Is(err, ErrInvalidContext) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Evaluate(e, append(Rules(), Rules()[0]), ctx0); err == nil {
		t.Error("duplicate rule accepted")
	}
	if _, err := Evaluate(e, []Rule{{ID: "X"}}, ctx0); err == nil {
		t.Error("rule without logic accepted")
	}
	bad := *e
	bad.Run.ID = "nope"
	if _, err := Evaluate(&bad, Rules(), ctx0); !errors.Is(err, ErrInvalidEvidence) {
		t.Errorf("invalid evidence: %v", err)
	}
}

// ML-DSA throughout → authentication passes; with hybrid key establishment
// the endpoint has no IR 8547 failure.
func TestIR8547MLDSA(t *testing.T) {
	key := func() crypto.Signer {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		must(t, err)
		return k
	}
	root := ca(t, "Root ML-DSA-65", key(), nil)
	lf := leaf(t, key(), root)
	f := newFx(t)
	f.observed(hs{profile: "default", group: x25519MLKEM768, sni: "svc.test", certs: []*node{lf, root}})
	a := eval(t, f.build(), ctx0, "IR8547-ALG-001", "CHROME-P256-LEAF-002")
	rs := results(a, "IR8547-ALG-001")
	if len(rs) != 3 {
		t.Fatalf("%d results", len(rs))
	}
	for _, r := range rs {
		expect(t, r, evidence.OutcomePass, "")
	}
	if len(a.Findings) != 0 {
		t.Errorf("findings %+v", a.Findings)
	}
	expect(t, one(t, a, "CHROME-P256-LEAF-002"), evidence.OutcomePass, "")
}
