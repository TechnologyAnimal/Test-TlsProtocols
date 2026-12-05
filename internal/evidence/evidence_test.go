package evidence_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ev "github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	mustT(t, err)
	return b
}

func loadEvidence(t *testing.T, path string) *ev.Evidence {
	t.Helper()
	e, err := ev.DecodeEvidence(bytes.NewReader(readFixture(t, path)), 0)
	mustT(t, err)
	return e
}

func loadAssessment(t *testing.T) *ev.Assessment {
	t.Helper()
	a, err := ev.DecodeAssessment(bytes.NewReader(readFixture(t, fixtureAssessment)), 0)
	mustT(t, err)
	return a
}

func codes(issues []ev.Issue, sev ev.IssueSeverity) []string {
	var out []string
	for _, i := range issues {
		if i.Severity == sev {
			out = append(out, i.Code)
		}
	}
	return out
}

// Fixtures are valid and canonical: decoding and re-encoding reproduces the
// committed bytes exactly.
func TestFixturesRoundTrip(t *testing.T) {
	for _, path := range []string{fixtureEvidence, fixtureMinimal} {
		raw := readFixture(t, path)
		e := loadEvidence(t, path)
		if issues := ev.Validate(e); len(issues) != 0 {
			t.Errorf("%s: %v", path, issues)
		}
		out, err := ev.Marshal(e)
		mustT(t, err)
		if !bytes.Equal(out, raw) {
			t.Errorf("%s: re-encoding differs from committed bytes", path)
		}
	}
	a := loadAssessment(t)
	if issues := ev.ValidateAssessment(a, loadEvidence(t, fixtureEvidence)); len(issues) != 0 {
		t.Errorf("assessment: %v", issues)
	}
	out, err := ev.MarshalAssessment(a)
	mustT(t, err)
	if !bytes.Equal(out, readFixture(t, fixtureAssessment)) {
		t.Error("assessment re-encoding differs from committed bytes")
	}
}

func TestFixtureCoverage(t *testing.T) {
	e := loadEvidence(t, fixtureEvidence)
	seen := map[ev.ObservationState]bool{}
	for _, o := range e.Observations {
		seen[o.State] = true
	}
	for _, s := range ev.ObservationStates {
		if !seen[s] {
			t.Errorf("complete fixture lacks state %q", s)
		}
	}
	outcomes := map[ev.Outcome]bool{}
	for _, r := range loadAssessment(t).Results {
		outcomes[r.Outcome] = true
	}
	for _, o := range ev.Outcomes {
		if !outcomes[o] {
			t.Errorf("assessment fixture lacks outcome %q", o)
		}
	}
}

// Canonical encoding does not depend on insertion order or time zone.
func TestDeterminism(t *testing.T) {
	e := loadEvidence(t, fixtureEvidence)
	want, err := ev.Digest(e)
	mustT(t, err)
	r := rand.New(rand.NewPCG(1, 2))
	shuffle := func(n int, swap func(i, j int)) { r.Shuffle(n, swap) }
	zone := time.FixedZone("UTC+5", 5*3600)
	for i := 0; i < 20; i++ {
		c := *e
		c.Targets, c.Endpoints, c.Observations = slices.Clone(e.Targets), slices.Clone(e.Endpoints), slices.Clone(e.Observations)
		c.Certificates, c.Keys, c.Algorithms = slices.Clone(e.Certificates), slices.Clone(e.Keys), slices.Clone(e.Algorithms)
		c.Relationships, c.TrustProfiles = slices.Clone(e.Relationships), slices.Clone(e.TrustProfiles)
		c.Run.Capabilities = slices.Clone(e.Run.Capabilities)
		shuffle(len(c.Targets), func(i, j int) { c.Targets[i], c.Targets[j] = c.Targets[j], c.Targets[i] })
		shuffle(len(c.Endpoints), func(i, j int) { c.Endpoints[i], c.Endpoints[j] = c.Endpoints[j], c.Endpoints[i] })
		shuffle(len(c.Observations), func(i, j int) { c.Observations[i], c.Observations[j] = c.Observations[j], c.Observations[i] })
		shuffle(len(c.Certificates), func(i, j int) { c.Certificates[i], c.Certificates[j] = c.Certificates[j], c.Certificates[i] })
		shuffle(len(c.Algorithms), func(i, j int) { c.Algorithms[i], c.Algorithms[j] = c.Algorithms[j], c.Algorithms[i] })
		shuffle(len(c.Relationships), func(i, j int) { c.Relationships[i], c.Relationships[j] = c.Relationships[j], c.Relationships[i] })
		shuffle(len(c.Run.Capabilities), func(i, j int) {
			c.Run.Capabilities[i], c.Run.Capabilities[j] = c.Run.Capabilities[j], c.Run.Capabilities[i]
		})
		c.Run.StartedAt = c.Run.StartedAt.In(zone)
		got, err := ev.Digest(&c)
		mustT(t, err)
		if got != want {
			t.Fatalf("digest changed after reordering: %s != %s", got, want)
		}
	}
	// Order-significant lists must NOT be sorted.
	for _, o := range e.Observations {
		if o.TLS != nil && o.TLS.Negotiated != nil {
			pc := o.TLS.Negotiated.PeerCertificates
			if slices.IsSorted(pc) && pc[0] > pc[len(pc)-1] {
				t.Error("presented chain was reordered")
			}
		}
	}
}

// The Builder is idempotent for identical content and refuses conflicting
// content under one identity.
func TestBuilderDedupAndConflict(t *testing.T) {
	b := ev.NewBuilder(baseRun("run:00000000000000000000000000000002", ev.CompletenessComplete))
	id1, err := b.AddTarget("Example.Test", nil)
	mustT(t, err)
	id2, err := b.AddTarget("example.test.", nil)
	mustT(t, err)
	if id1 != id2 {
		t.Fatal("normalized names must share an identity")
	}
	if _, err := b.AddTarget("example.test", map[string]string{"owner": "x"}); !errors.Is(err, ev.ErrConflict) {
		t.Fatalf("label conflict: got %v", err)
	}
	o := ev.Observation{TargetID: id1, Protocol: ev.ProtocolDNS, Profile: "resolve", StartedAt: at(1), CompletedAt: at(1),
		State: ev.StateUnreachable, Reason: &ev.Reason{Code: "dns_nxdomain"}, DNS: &ev.DNSObservation{Name: "example.test"}}
	_, err = b.AddObservation(o)
	mustT(t, err)
	_, err = b.AddObservation(o)
	mustT(t, err)
	o.State = ev.StateInconclusive
	if _, err := b.AddObservation(o); !errors.Is(err, ev.ErrConflict) {
		t.Fatalf("observation conflict: got %v", err)
	}
	e, _, err := b.Build()
	mustT(t, err)
	if len(e.Targets) != 1 || len(e.Observations) != 1 || len(e.Targets[0].Inputs) != 2 {
		t.Fatalf("dedup failed: %+v", e.Targets)
	}
	if err := b.AddAlgorithms("alg:kex:not-a-thing"); err == nil {
		t.Fatal("unknown vocabulary algorithm accepted")
	}
	for _, bad := range []string{"", "bad name", "fe80::1%en0", strings.Repeat("a", 254)} {
		if _, err := b.AddTarget(bad, nil); err == nil {
			t.Errorf("AddTarget(%q) accepted", bad)
		}
	}
}

func TestNormalizeTargetName(t *testing.T) {
	for in, want := range map[string]string{
		"API.Example.Test.": "dns_name api.example.test",
		"192.0.2.1":         "ip_address 192.0.2.1",
		"::ffff:192.0.2.1":  "ip_address 192.0.2.1",
		"2001:DB8::1":       "ip_address 2001:db8::1",
		" host.test ":       "dns_name host.test",
	} {
		k, n, err := ev.NormalizeTargetName(in)
		mustT(t, err)
		if got := string(k) + " " + n; got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

// mutation applies one change to a decoded copy of the complete fixture.
type mutation struct {
	name string
	code string // expected error code
	fn   func(e *ev.Evidence)
}

func obsByState(e *ev.Evidence, s ev.ObservationState) *ev.Observation {
	for i := range e.Observations {
		if e.Observations[i].State == s && e.Observations[i].Protocol == ev.ProtocolTLS {
			return &e.Observations[i]
		}
	}
	panic("no observation in state " + string(s))
}

// Each documented invariant is enforced: one mutation, one expected code.
func TestValidateRejectsInvariantViolations(t *testing.T) {
	cases := []mutation{
		{"unknown major", "unsupported_version", func(e *ev.Evidence) { e.SchemaVersion = "2.0.0" }},
		{"wrong kind", "wrong_kind", func(e *ev.Evidence) { e.Kind = ev.KindAssessment }},
		{"bad run id", "invalid_format", func(e *ev.Evidence) { e.Run.ID = "run:xyz" }},
		{"run time order", "time_order", func(e *ev.Evidence) { e.Run.CompletedAt = e.Run.StartedAt.Add(-time.Second) }},
		{"non-UTC timestamp", "timestamp_not_utc", func(e *ev.Evidence) { e.Run.StartedAt = e.Run.StartedAt.In(time.FixedZone("X", 3600)) }},
		{"complete with truncations", "inconsistent_completeness", func(e *ev.Evidence) { e.Run.Completeness = ev.CompletenessComplete }},
		{"unknown state", "invalid_enum_value", func(e *ev.Evidence) { e.Observations[0].State = "maybe" }},
		{"target id tampered", "id_mismatch", func(e *ev.Evidence) { e.Targets[0].Name = "other.example.test" }},
		{"unnormalized dns name", "invalid_name", func(e *ev.Evidence) { e.Targets[0].Name = "Upper.Example.Test" }},
		{"endpoint port", "out_of_range", func(e *ev.Evidence) { e.Endpoints[0].Port = 70000 }},
		{"non-canonical address", "invalid_address", func(e *ev.Evidence) { e.Endpoints[0].Address = "::ffff:192.0.2.20" }},
		{"duplicate target", "duplicate_id", func(e *ev.Evidence) { e.Targets = append(e.Targets, e.Targets[0]) }},
		{"observation id tampered", "id_mismatch", func(e *ev.Evidence) { e.Observations[0].Profile = "other" }},
		{"observation run window", "time_order", func(e *ev.Evidence) { e.Observations[0].CompletedAt = e.Run.CompletedAt.Add(time.Hour) }},
		{"dangling target", "dangling_ref", func(e *ev.Evidence) { e.Observations[0].TargetID = "tgt:00000000000000000000000000000000" }},
		{"observed with reason", "unexpected_field", func(e *ev.Evidence) { obsByState(e, ev.StateObserved).Reason = &ev.Reason{Code: "x"} }},
		{"observed without negotiated", "required", func(e *ev.Evidence) { obsByState(e, ev.StateObserved).TLS.Negotiated = nil }},
		{"rejected without reason", "required", func(e *ev.Evidence) { obsByState(e, ev.StateRejected).Reason = nil }},
		{"unreachable with negotiated", "unexpected_field", func(e *ev.Evidence) {
			obsByState(e, ev.StateUnreachable).TLS.Negotiated = obsByState(e, ev.StateObserved).TLS.Negotiated
		}},
		{"payload mismatch", "unexpected_field", func(e *ev.Evidence) { obsByState(e, ev.StateRejected).DNS = &ev.DNSObservation{Name: "x"} }},
		{"missing payload", "required", func(e *ev.Evidence) { obsByState(e, ev.StateRejected).TLS = nil }},
		{"bad reason code", "invalid_format", func(e *ev.Evidence) { obsByState(e, ev.StateRejected).Reason.Code = "Has Spaces" }},
		{"dangling peer certificate", "dangling_ref", func(e *ev.Evidence) {
			n := obsByState(e, ev.StateObserved).TLS.Negotiated
			n.PeerCertificates = append(slices.Clone(n.PeerCertificates), "cert:sha256:"+strings.Repeat("0", 64))
		}},
		{"certificate DER tampered", "id_mismatch", func(e *ev.Evidence) {
			d := slices.Clone(e.Certificates[0].DER)
			d[len(d)-1] ^= 1
			e.Certificates[0].DER = d
		}},
		{"certificate key swapped", "fact_mismatch", func(e *ev.Evidence) {
			e.Certificates[0].KeyID, e.Certificates[1].KeyID = e.Certificates[1].KeyID, e.Certificates[0].KeyID
		}},
		{"certificate serial", "fact_mismatch", func(e *ev.Evidence) { e.Certificates[0].SerialNumber = "ff" }},
		{"vocabulary drift", "algorithm_definition_mismatch", func(e *ev.Evidence) {
			for i := range e.Algorithms {
				if e.Algorithms[i].ID == "alg:ec:p-256" {
					e.Algorithms[i].Curve = "P-384"
				}
			}
		}},
		{"dangling component", "dangling_ref", func(e *ev.Evidence) {
			e.Algorithms = slices.DeleteFunc(e.Algorithms, func(a ev.Algorithm) bool { return a.ID == "alg:kem:ml-kem-768" })
		}},
		{"reference dataset without provenance", "required", func(e *ev.Evidence) {
			for i := range e.TrustProfiles {
				if e.TrustProfiles[i].Kind == ev.TrustReferenceDataset {
					e.TrustProfiles[i].Source.RetrievedAt = nil
				}
			}
		}},
		{"path not from leaf", "fact_mismatch", func(e *ev.Evidence) {
			p := &e.TrustPaths[0]
			p.Certificates = p.Certificates[1:]
			p.ID = ev.TrustPathID(p.ObservationID, p.TrustProfileID, p.Verifier, p.Certificates)
		}},
		{"valid path with failed check", "inconsistent_status", func(e *ev.Evidence) { e.TrustPaths[0].Checks[0].Result = ev.CheckFailed }},
		{"relationship wrong kinds", "dangling_ref", func(e *ev.Evidence) {
			e.Relationships = append(e.Relationships, ev.Relationship{Type: ev.RelResolvesTo, From: e.Certificates[0].ID, To: e.Endpoints[0].ID})
		}},
		{"duplicate relationship", "duplicate_relationship", func(e *ev.Evidence) { e.Relationships = append(e.Relationships, e.Relationships[0]) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := loadEvidence(t, fixtureEvidence)
			tc.fn(e)
			got := codes(ev.Validate(e), ev.IssueError)
			if !slices.Contains(got, tc.code) {
				t.Errorf("want error %q, got %v", tc.code, got)
			}
			if ev.Err(ev.Validate(e)) == nil {
				t.Error("Err returned nil for an invalid document")
			}
		})
	}
}

// Invariant 6: missing evidence never becomes a pass.
func TestNoPassWithoutEvidence(t *testing.T) {
	e := loadEvidence(t, fixtureEvidence)
	stateRef := func(s ev.ObservationState) string { return obsByState(e, s).ID }
	mutate := func(fn func(a *ev.Assessment)) []string {
		a := loadAssessment(t)
		fn(a)
		return codes(ev.ValidateAssessment(a, e), ev.IssueError)
	}
	for _, s := range []ev.ObservationState{ev.StateInconclusive, ev.StateUnreachable, ev.StateUnsupportedByScanner, ev.StateNotAttempted} {
		got := mutate(func(a *ev.Assessment) {
			r := &a.Results[0]
			r.Outcome, r.Reason, r.EvidenceRefs = ev.OutcomePass, nil, []string{stateRef(s)}
		})
		if !slices.Contains(got, "missing_evidence") {
			t.Errorf("pass resting on %s accepted: %v", s, got)
		}
	}
	got := mutate(func(a *ev.Assessment) {
		r := &a.Results[0]
		r.Outcome, r.Reason, r.EvidenceRefs = ev.OutcomePass, nil, nil
	})
	if !slices.Contains(got, "missing_evidence") {
		t.Errorf("pass without references accepted: %v", got)
	}
	// Mixed support: one positive observation does not launder a gap.
	got = mutate(func(a *ev.Assessment) {
		r := &a.Results[0]
		r.Outcome, r.Reason, r.EvidenceRefs = ev.OutcomePass, nil, []string{stateRef(ev.StateObserved), stateRef(ev.StateUnreachable)}
	})
	if !slices.Contains(got, "missing_evidence") {
		t.Errorf("pass with a mixed reference set accepted: %v", got)
	}
	// Without the evidence document, the structural rule still applies.
	a := loadAssessment(t)
	a.Results[0].Outcome, a.Results[0].Reason, a.Results[0].EvidenceRefs = ev.OutcomePass, nil, []string{"tgt:x"}
	if !slices.Contains(codes(ev.ValidateAssessment(a, nil), ev.IssueError), "missing_evidence") {
		t.Error("pass without observation refs accepted when evidence is absent")
	}
}

func TestValidateAssessmentRejects(t *testing.T) {
	e := loadEvidence(t, fixtureEvidence)
	cases := []struct {
		name, code string
		fn         func(a *ev.Assessment)
	}{
		{"digest mismatch", "digest_mismatch", func(a *ev.Assessment) { a.Evidence.Digest = ev.DigestBytes(nil) }},
		{"result id tampered", "id_mismatch", func(a *ev.Assessment) { a.Results[0].RuleVersion = "9" }},
		{"indeterminate without reason", "required", func(a *ev.Assessment) {
			for i := range a.Results {
				if a.Results[i].Outcome == ev.OutcomeIndeterminate {
					a.Results[i].Reason = nil
				}
			}
		}},
		{"finding from pass", "inconsistent_outcome", func(a *ev.Assessment) {
			for i := range a.Results {
				if a.Results[i].Outcome == ev.OutcomeFail {
					a.Results[i].Outcome = ev.OutcomePass
				}
			}
		}},
		{"announced without date", "required", func(a *ev.Assessment) {
			for i := range a.Findings {
				if a.Findings[i].Lifecycle == ev.LifecycleAnnounced {
					a.Findings[i].EffectiveDate = ""
				}
			}
		}},
		{"as_of with time", "invalid_format", func(a *ev.Assessment) { a.AsOf = "2027-03-15T00:00:00Z" }},
		{"dangling subject", "dangling_ref", func(a *ev.Assessment) {
			r := &a.Results[0]
			r.Subjects = []string{"ep:00000000000000000000000000000000"}
			*r = ev.NewResult(*r)
		}},
		{"unknown outcome", "invalid_enum_value", func(a *ev.Assessment) { a.Results[0].Outcome = "unknown" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := loadAssessment(t)
			tc.fn(a)
			if got := codes(ev.ValidateAssessment(a, e), ev.IssueError); !slices.Contains(got, tc.code) {
				t.Errorf("want %q, got %v", tc.code, got)
			}
		})
	}
}

// Compatibility: unknown majors are rejected; a newer minor with unknown
// fields and enum values decodes, and unknown enums become warnings.
func TestCompatibility(t *testing.T) {
	raw := readFixture(t, fixtureEvidence)
	var m map[string]any
	mustT(t, json.Unmarshal(raw, &m))
	set := func(mut func(m map[string]any)) []byte {
		var c map[string]any
		mustT(t, json.Unmarshal(raw, &c))
		mut(c)
		b, err := json.Marshal(c)
		mustT(t, err)
		return b
	}
	for _, v := range []string{"2.0.0", "0.9.0", "1.0", "01.0.0", ""} {
		b := set(func(m map[string]any) { m["schema_version"] = v })
		if _, err := ev.DecodeEvidence(bytes.NewReader(b), 0); !errors.Is(err, ev.ErrUnsupportedVersion) {
			t.Errorf("version %q: got %v", v, err)
		}
	}
	b := set(func(m map[string]any) { m["kind"] = "assessment" })
	if _, err := ev.DecodeEvidence(bytes.NewReader(b), 0); !errors.Is(err, ev.ErrWrongKind) {
		t.Errorf("wrong kind: %v", err)
	}
	if _, err := ev.DecodeEvidence(bytes.NewReader(append(slices.Clone(raw), []byte(`{}`)...)), 0); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := ev.DecodeEvidence(bytes.NewReader(raw), int64(len(raw)-1)); !errors.Is(err, ev.ErrTooLarge) {
		t.Errorf("size limit: %v", err)
	}

	future := set(func(m map[string]any) {
		m["schema_version"] = "1.1.0"
		m["future_top_level"] = true
		obs := m["observations"].([]any)
		o := obs[0].(map[string]any)
		o["state"] = "partially_observed"
		o["future_field"] = map[string]any{"x": 1}
	})
	e, err := ev.DecodeEvidence(bytes.NewReader(future), 0)
	mustT(t, err)
	issues := ev.Validate(e)
	if errs := codes(issues, ev.IssueError); len(errs) != 0 {
		t.Errorf("newer minor produced errors: %v", issues)
	}
	if !slices.Contains(codes(issues, ev.IssueWarning), "unknown_enum_value") {
		t.Errorf("unknown enum in newer minor not reported: %v", issues)
	}
	// The same unknown value in the supported minor is an error.
	e.SchemaVersion = ev.SchemaVersion
	if !slices.Contains(codes(ev.Validate(e), ev.IssueError), "invalid_enum_value") {
		t.Error("unknown enum accepted in the supported minor version")
	}
}

func TestAlgorithmVocabulary(t *testing.T) {
	distinct := []string{"alg:ec:p-256", "alg:ec:p-384", "alg:ec:secp256k1", "alg:kex:x25519", "alg:kex:secp256r1",
		"alg:kex:x25519mlkem768", "alg:kex:secp256r1mlkem768", "alg:kex:mlkem1024", "alg:sig:ecdsa-sha256", "alg:sig:ml-dsa-65"}
	for _, id := range distinct {
		if _, ok := ev.KnownAlgorithm(id); !ok {
			t.Errorf("%s missing from vocabulary", id)
		}
	}
	for code, want := range map[uint16]string{23: "alg:kex:secp256r1", 29: "alg:kex:x25519", 514: "alg:kex:mlkem1024",
		4587: "alg:kex:secp256r1mlkem768", 4588: "alg:kex:x25519mlkem768", 4589: "alg:kex:secp384r1mlkem1024"} {
		if got, ok := ev.GroupAlgorithmID(code); !ok || got != want {
			t.Errorf("group %d: got %s", code, got)
		}
	}
	if got, ok := ev.GroupAlgorithmID(0xfafa); ok || got != "alg:kex:iana:0xfafa" {
		t.Errorf("unknown group mapped to %s", got)
	}
	h, _ := ev.KnownAlgorithm("alg:kex:x25519mlkem768")
	if h.Primitive != ev.PrimitiveCombiner || len(h.IANA) != 1 || h.IANA[0].Code != 0x11EC {
		t.Errorf("hybrid definition: %+v", h)
	}
	// Every table entry validates against itself and resolves its components.
	b := ev.NewBuilder(baseRun("run:00000000000000000000000000000003", ev.CompletenessComplete))
	mustT(t, b.AddAlgorithms(distinct...))
	_, issues, err := b.Build()
	if err != nil || len(issues) != 0 {
		t.Fatalf("vocabulary does not validate: %v %v", err, issues)
	}
}

func TestBuilderFromCopiesAndExtends(t *testing.T) {
	e, err := ev.DecodeEvidence(bytes.NewReader(readFixture(t, fixtureEvidence)), 0)
	mustT(t, err)
	before, err := ev.Marshal(e)
	mustT(t, err)
	b, err := ev.BuilderFrom(e)
	mustT(t, err)
	// Re-adding an existing entity is a no-op; a conflicting one is rejected.
	if _, err := b.AddEndpoint(netip.MustParseAddr("192.0.2.10"), 443); err != nil {
		t.Fatalf("re-adding an existing endpoint: %v", err)
	}
	if _, err := b.AddTarget("api.example.test", map[string]string{"owner": "someone-else"}); !errors.Is(err, ev.ErrConflict) {
		t.Fatalf("conflicting target: %v", err)
	}
	b.Relate(e.Relationships[0].Type, e.Relationships[0].From, e.Relationships[0].To) // existing edge: no duplicate
	if _, err := b.AddEndpoint(netip.MustParseAddr("192.0.2.99"), 443); err != nil {
		t.Fatal(err)
	}
	out, issues, err := b.Build()
	if err != nil || len(issues) != 0 {
		t.Fatalf("build: %v %v", err, issues)
	}
	if len(out.Endpoints) != len(e.Endpoints)+1 || len(out.Relationships) != len(e.Relationships) {
		t.Errorf("endpoints %d→%d, relationships %d→%d", len(e.Endpoints), len(out.Endpoints), len(e.Relationships), len(out.Relationships))
	}
	after, err := ev.Marshal(e)
	mustT(t, err)
	if !bytes.Equal(before, after) {
		t.Error("BuilderFrom mutated its input")
	}
}
