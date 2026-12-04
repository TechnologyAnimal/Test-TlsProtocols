package evidence

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Issue is one validation finding about a document.
type Issue struct {
	Severity IssueSeverity
	Path     string // JSON-pointer-like location, e.g. /observations/3/state
	Code     string // stable machine-readable code, e.g. "id_mismatch"
	Message  string
}

func (i Issue) String() string {
	return fmt.Sprintf("%s %s %s: %s", i.Severity, i.Path, i.Code, i.Message)
}

// ValidationError carries the error-level issues of a document.
type ValidationError struct{ Issues []Issue }

func (e *ValidationError) Error() string {
	if len(e.Issues) == 1 {
		return "evidence: invalid document: " + e.Issues[0].String()
	}
	return fmt.Sprintf("evidence: invalid document: %s (and %d more)", e.Issues[0], len(e.Issues)-1)
}

// Err returns a *ValidationError holding the error-level issues, or nil.
func Err(issues []Issue) error {
	var errs []Issue
	for _, i := range issues {
		if i.Severity == IssueError {
			errs = append(errs, i)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return &ValidationError{Issues: errs}
}

// Limits on untrusted input.
const (
	MaxCertificateDER = 64 << 10
	maxNameLen        = 253
)

var (
	reRunID      = regexp.MustCompile(`^run:[0-9a-f]{32}$`)
	reDigest     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reCertID     = regexp.MustCompile(`^cert:sha256:[0-9a-f]{64}$`)
	reKeyID      = regexp.MustCompile(`^key:sha256:[0-9a-f]{64}$`)
	reAlgID      = regexp.MustCompile(`^alg:[a-z0-9][a-z0-9._:-]*$`)
	reCode       = regexp.MustCompile(`^[a-z][a-z0-9_.-]*$`)
	reDNSName    = regexp.MustCompile(`^[a-z0-9_*]([a-z0-9_*-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)
	dateLayout   = "2006-01-02"
	positiveObsv = []ObservationState{StateObserved, StateRejected}
)

type validator struct {
	issues  []Issue
	lenient bool // document declares a newer minor version
}

func (v *validator) add(sev IssueSeverity, path, code, format string, args ...any) {
	v.issues = append(v.issues, Issue{Severity: sev, Path: path, Code: code, Message: fmt.Sprintf(format, args...)})
}

func (v *validator) errf(path, code, format string, args ...any) {
	v.add(IssueError, path, code, format, args...)
}

// enum reports an unknown value as an error, or as a warning when the
// document declares a newer minor version. It returns whether the value is known.
func enum[T ~string](v *validator, path string, set []T, val T) bool {
	if slices.Contains(set, val) {
		return true
	}
	if v.lenient && val != "" {
		v.add(IssueWarning, path, "unknown_enum_value", "value %q is not known to schema %s", val, SchemaVersion)
	} else {
		v.errf(path, "invalid_enum_value", "value %q is not one of %v", val, set)
	}
	return false
}

func (v *validator) nonEmpty(path, val string) {
	if strings.TrimSpace(val) == "" {
		v.errf(path, "required", "must not be empty")
	}
}

func (v *validator) match(path string, re *regexp.Regexp, val string) bool {
	if !re.MatchString(val) {
		v.errf(path, "invalid_format", "%q does not match %s", val, re)
		return false
	}
	return true
}

func (v *validator) timestamp(path string, t time.Time) {
	if t.IsZero() {
		v.errf(path, "required", "timestamp is missing")
		return
	}
	if _, off := t.Zone(); off != 0 {
		v.errf(path, "timestamp_not_utc", "timestamp %s is not UTC", t.Format(time.RFC3339))
	}
}

func (v *validator) version(path, s string, kind, want Kind) {
	ver, err := parseVersion(s)
	if err != nil || ver.major != supportedMajor {
		v.errf(path+"schema_version", "unsupported_version", "schema version %q is not supported (major %d)", s, supportedMajor)
	}
	if kind != want {
		v.errf(path+"kind", "wrong_kind", "kind is %q, want %q", kind, want)
	}
}

func (v *validator) unique(path string, seen map[string]bool, id string) {
	if seen[id] {
		v.errf(path, "duplicate_id", "id %q appears more than once", id)
	}
	seen[id] = true
}

func (v *validator) derived(path, got, want string) {
	if got != want {
		v.errf(path, "id_mismatch", "id %q does not match its content (want %q)", got, want)
	}
}

func (v *validator) code(path string, c string) {
	if c == "" {
		v.errf(path, "required", "code is missing")
		return
	}
	v.match(path, reCode, c)
}

func canonicalAddr(s string) bool {
	// IPv4-mapped IPv6 addresses are recorded in their IPv4 form.
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == "" && !a.Is4In6() && a.String() == s
}

// Validate checks every documented invariant of an evidence document and
// returns all issues found. Use Err to turn them into an error.
func Validate(e *Evidence) []Issue {
	v := &validator{lenient: newerMinor(e.SchemaVersion)}
	v.version("/", e.SchemaVersion, e.Kind, KindEvidence)
	r := e.Run
	v.match("/run/id", reRunID, r.ID)
	v.timestamp("/run/started_at", r.StartedAt)
	v.timestamp("/run/completed_at", r.CompletedAt)
	if r.CompletedAt.Before(r.StartedAt) {
		v.errf("/run/completed_at", "time_order", "completed_at precedes started_at")
	}
	for _, f := range [][2]string{{"name", r.Scanner.Name}, {"version", r.Scanner.Version}, {"go_version", r.Scanner.GoVersion}, {"os", r.Scanner.OS}, {"arch", r.Scanner.Arch}} {
		v.nonEmpty("/run/scanner/"+f[0], f[1])
	}
	enum(v, "/run/scanner/crypto_mode/fips140", FIPS140Modes, r.Scanner.CryptoMode.FIPS140)
	if r.ConfigDigest != "" {
		v.match("/run/config_digest", reDigest, r.ConfigDigest)
	}
	seen := map[string]bool{}
	for i, c := range r.Capabilities {
		p := fmt.Sprintf("/run/capabilities/%d", i)
		v.code(p+"/id", c.ID)
		v.unique(p+"/id", seen, "cap\x00"+c.ID)
		enum(v, p+"/status", CapabilityStatuses, c.Status)
	}
	for i, l := range r.Limitations {
		p := fmt.Sprintf("/run/limitations/%d", i)
		v.code(p+"/code", l.Code)
		v.unique(p+"/code", seen, "lim\x00"+l.Code)
		v.nonEmpty(p+"/detail", l.Detail)
	}
	enum(v, "/run/completeness", Completenesses, r.Completeness)
	for i, t := range r.Truncations {
		p := fmt.Sprintf("/run/truncations/%d", i)
		v.code(p+"/code", t.Code)
		v.nonEmpty(p+"/detail", t.Detail)
		if t.Omitted < 0 {
			v.errf(p+"/omitted", "out_of_range", "must be >= 0")
		}
	}
	if r.Completeness == CompletenessComplete && len(r.Truncations) > 0 {
		v.errf("/run/completeness", "inconsistent_completeness", "a complete run cannot have truncations")
	}

	kinds := map[string]string{} // entity id → collection
	reg := func(coll string, path string, id string) {
		if _, dup := kinds[id]; dup {
			v.errf(path, "duplicate_id", "id %q appears more than once", id)
		}
		kinds[id] = coll
	}
	targets := map[string]Target{}
	for i, t := range e.Targets {
		p := fmt.Sprintf("/targets/%d", i)
		reg("target", p+"/id", t.ID)
		targets[t.ID] = t
		if enum(v, p+"/kind", TargetKinds, t.Kind) {
			v.derived(p+"/id", t.ID, TargetID(t.Kind, t.Name))
		}
		switch t.Kind {
		case TargetDNSName:
			if len(t.Name) > maxNameLen || !reDNSName.MatchString(t.Name) {
				v.errf(p+"/name", "invalid_name", "%q is not a normalized DNS name (lowercase, no trailing dot)", t.Name)
			}
		case TargetIPAddress:
			if !canonicalAddr(t.Name) {
				v.errf(p+"/name", "invalid_address", "%q is not a canonical IP literal", t.Name)
			}
		}
		if len(t.Inputs) == 0 {
			v.errf(p+"/inputs", "required", "at least one original input is required")
		}
	}
	for i, x := range e.Endpoints {
		p := fmt.Sprintf("/endpoints/%d", i)
		reg("endpoint", p+"/id", x.ID)
		enum(v, p+"/transport", Transports, x.Transport)
		v.derived(p+"/id", x.ID, EndpointID(x.Transport, x.Address, x.Port))
		if !canonicalAddr(x.Address) {
			v.errf(p+"/address", "invalid_address", "%q is not a canonical IP literal", x.Address)
		}
		if x.Port < 1 || x.Port > 65535 {
			v.errf(p+"/port", "out_of_range", "port %d is outside 1-65535", x.Port)
		}
	}

	algs := map[string]Algorithm{}
	for i, a := range e.Algorithms {
		p := fmt.Sprintf("/algorithms/%d", i)
		reg("algorithm", p+"/id", a.ID)
		algs[a.ID] = a
		v.match(p+"/id", reAlgID, a.ID)
		v.nonEmpty(p+"/name", a.Name)
		v.nonEmpty(p+"/family", a.Family)
		enum(v, p+"/primitive", AlgorithmPrimitives, a.Primitive)
		for j, ref := range a.IANA {
			enum(v, fmt.Sprintf("%s/iana/%d/registry", p, j), IANARegistries, ref.Registry)
		}
		if a.Primitive == PrimitiveCombiner && len(a.Components) < 2 {
			v.errf(p+"/components", "required", "a combiner needs at least two components")
		}
		if want, ok := KnownAlgorithm(a.ID); ok && !algorithmEqual(a, want) {
			v.errf(p, "algorithm_definition_mismatch", "%s differs from the canonical vocabulary", a.ID)
		}
	}
	for i, a := range e.Algorithms {
		for j, c := range a.Components {
			if _, ok := algs[c]; !ok {
				v.errf(fmt.Sprintf("/algorithms/%d/components/%d", i, j), "dangling_ref", "algorithm %q is not defined", c)
			}
		}
	}
	keys := map[string]bool{}
	for i, k := range e.Keys {
		p := fmt.Sprintf("/keys/%d", i)
		reg("key", p+"/id", k.ID)
		keys[k.ID] = true
		v.match(p+"/id", reKeyID, k.ID)
		if _, ok := algs[k.AlgorithmID]; !ok {
			v.errf(p+"/algorithm_id", "dangling_ref", "algorithm %q is not defined", k.AlgorithmID)
		}
		if k.Size < 0 {
			v.errf(p+"/size", "out_of_range", "must be >= 0")
		}
	}
	certs := map[string]bool{}
	for i, c := range e.Certificates {
		p := fmt.Sprintf("/certificates/%d", i)
		reg("certificate", p+"/id", c.ID)
		certs[c.ID] = true
		v.validateCertificate(p, c, keys, algs)
	}

	obs := map[string]Observation{}
	for i, o := range e.Observations {
		p := fmt.Sprintf("/observations/%d", i)
		reg("observation", p+"/id", o.ID)
		obs[o.ID] = o
		v.validateObservation(p, e, o, targets, kinds, certs)
	}

	for i, t := range e.TrustProfiles {
		p := fmt.Sprintf("/trust_profiles/%d", i)
		reg("trust_profile", p+"/id", t.ID)
		enum(v, p+"/kind", TrustProfileKinds, t.Kind)
		v.nonEmpty(p+"/name", t.Name)
		v.match(p+"/source/digest", reDigest, t.Source.Digest)
		v.derived(p+"/id", t.ID, TrustProfileID(t.Kind, t.Name, t.Source.Digest))
		if t.AnchorCount < 0 {
			v.errf(p+"/anchor_count", "out_of_range", "must be >= 0")
		}
		if t.Source.RetrievedAt != nil {
			v.timestamp(p+"/source/retrieved_at", *t.Source.RetrievedAt)
		}
		if t.Kind == TrustReferenceDataset {
			// Provenance is mandatory for embedded reference datasets (ADR-005).
			v.nonEmpty(p+"/source/url", t.Source.URL)
			v.nonEmpty(p+"/source/commit", t.Source.Commit)
			v.nonEmpty(p+"/source/license", t.Source.License)
			if t.Source.RetrievedAt == nil {
				v.errf(p+"/source/retrieved_at", "required", "reference datasets must record their retrieval date")
			}
		}
		for j, l := range t.Limitations {
			v.code(fmt.Sprintf("%s/limitations/%d", p, j), l)
		}
	}
	for i, t := range e.TrustPaths {
		p := fmt.Sprintf("/trust_paths/%d", i)
		reg("trust_path", p+"/id", t.ID)
		v.validatePath(p, t, obs, kinds, certs)
	}

	relSeen := map[Relationship]bool{}
	for i, rel := range e.Relationships {
		p := fmt.Sprintf("/relationships/%d", i)
		if relSeen[rel] {
			v.errf(p, "duplicate_relationship", "relationship appears more than once")
		}
		relSeen[rel] = true
		if !enum(v, p+"/type", RelationshipTypes, rel.Type) {
			continue
		}
		want := map[RelationshipType][2]string{RelResolvesTo: {"target", "endpoint"}, RelIssuedBy: {"certificate", "certificate"}}[rel.Type]
		if kinds[rel.From] != want[0] {
			v.errf(p+"/from", "dangling_ref", "%q is not a %s in this document", rel.From, want[0])
		}
		if kinds[rel.To] != want[1] {
			v.errf(p+"/to", "dangling_ref", "%q is not a %s in this document", rel.To, want[1])
		}
	}
	return v.issues
}

func algorithmEqual(a, b Algorithm) bool {
	return a.ID == b.ID && a.Name == b.Name && a.Family == b.Family && a.Primitive == b.Primitive &&
		a.Curve == b.Curve && a.ParameterSet == b.ParameterSet && a.OID == b.OID &&
		slices.Equal(a.IANA, b.IANA) && slices.Equal(a.Components, b.Components)
}

func (v *validator) validateCertificate(p string, c Certificate, keys map[string]bool, algs map[string]Algorithm) {
	v.match(p+"/id", reCertID, c.ID)
	switch {
	case len(c.DER) == 0:
		v.errf(p+"/der", "required", "DER is missing")
		return
	case len(c.DER) > MaxCertificateDER:
		v.errf(p+"/der", "too_large", "DER is %d bytes (limit %d)", len(c.DER), MaxCertificateDER)
		return
	}
	v.derived(p+"/id", c.ID, CertificateID(c.DER))
	if !keys[c.KeyID] {
		v.errf(p+"/key_id", "dangling_ref", "key %q is not defined", c.KeyID)
	}
	if _, ok := algs[c.SignatureAlgorithmID]; !ok {
		v.errf(p+"/signature_algorithm_id", "dangling_ref", "algorithm %q is not defined", c.SignatureAlgorithmID)
	}
	v.timestamp(p+"/not_before", c.NotBefore)
	v.timestamp(p+"/not_after", c.NotAfter)
	x, err := x509.ParseCertificate(c.DER)
	if err != nil {
		v.add(IssueWarning, p+"/der", "certificate_unparsed", "cross-checks skipped: %v", err)
		return
	}
	// Recorded facts must agree with the DER they claim to describe.
	if c.KeyID != KeyID(x.RawSubjectPublicKeyInfo) {
		v.errf(p+"/key_id", "fact_mismatch", "key_id does not match the certificate's SubjectPublicKeyInfo")
	}
	if c.SerialNumber != serialHex(x) {
		v.errf(p+"/serial_number", "fact_mismatch", "serial number does not match the DER")
	}
	if !c.NotBefore.Equal(x.NotBefore) || !c.NotAfter.Equal(x.NotAfter) {
		v.errf(p+"/not_before", "fact_mismatch", "validity period does not match the DER")
	}
	if c.SignatureAlgorithmID != signatureAlgorithmID(x) {
		v.errf(p+"/signature_algorithm_id", "fact_mismatch", "signature algorithm does not match the DER")
	}
}

func (v *validator) validateObservation(p string, e *Evidence, o Observation, targets map[string]Target, kinds map[string]string, certs map[string]bool) {
	t, ok := targets[o.TargetID]
	if !ok {
		v.errf(p+"/target_id", "dangling_ref", "target %q is not defined", o.TargetID)
	}
	if o.EndpointID != "" && kinds[o.EndpointID] != "endpoint" {
		v.errf(p+"/endpoint_id", "dangling_ref", "endpoint %q is not defined", o.EndpointID)
	}
	knownProto := enum(v, p+"/protocol", Protocols, o.Protocol)
	v.nonEmpty(p+"/profile", o.Profile)
	if o.Sequence < 0 {
		v.errf(p+"/sequence", "out_of_range", "must be >= 0")
	}
	v.derived(p+"/id", o.ID, ObservationID(e.Run.ID, o.TargetID, o.EndpointID, o.Protocol, o.Profile, o.Sequence))
	v.timestamp(p+"/started_at", o.StartedAt)
	v.timestamp(p+"/completed_at", o.CompletedAt)
	if o.CompletedAt.Before(o.StartedAt) {
		v.errf(p+"/completed_at", "time_order", "completed_at precedes started_at")
	}
	if o.StartedAt.Before(e.Run.StartedAt) || o.CompletedAt.After(e.Run.CompletedAt) {
		v.errf(p, "time_order", "observation lies outside the run window")
	}
	knownState := enum(v, p+"/state", ObservationStates, o.State)
	for j, l := range o.Limitations {
		v.code(fmt.Sprintf("%s/limitations/%d", p, j), l)
	}
	observed := o.State == StateObserved
	switch {
	case observed && o.Reason != nil:
		v.errf(p+"/reason", "unexpected_field", "an observed attempt carries no reason")
	case !observed && o.Reason == nil && knownState:
		v.errf(p+"/reason", "required", "state %q requires a reason", o.State)
	case o.Reason != nil:
		v.code(p+"/reason/code", o.Reason.Code)
	}

	// Discriminator: exactly the payload named by Protocol.
	payloads := map[Protocol]bool{ProtocolDNS: o.DNS != nil, ProtocolTLS: o.TLS != nil}
	for proto, present := range payloads {
		if present && proto != o.Protocol {
			v.errf(p+"/"+string(proto), "unexpected_field", "payload %q does not match protocol %q", proto, o.Protocol)
		}
	}
	if knownProto && !payloads[o.Protocol] {
		v.errf(p+"/"+string(o.Protocol), "required", "protocol %q requires its payload", o.Protocol)
	}

	switch o.Protocol {
	case ProtocolDNS:
		if o.EndpointID != "" {
			v.errf(p+"/endpoint_id", "unexpected_field", "a name resolution has no endpoint")
		}
		if o.DNS == nil {
			return
		}
		if ok && o.DNS.Name != t.Name {
			v.errf(p+"/dns/name", "fact_mismatch", "resolved name %q differs from target name %q", o.DNS.Name, t.Name)
		}
		if observed && len(o.DNS.Addresses) == 0 {
			v.errf(p+"/dns/addresses", "required", "an observed resolution has at least one address")
		}
		if !observed && len(o.DNS.Addresses) > 0 {
			v.errf(p+"/dns/addresses", "unexpected_field", "only an observed resolution has addresses")
		}
		for j, a := range o.DNS.Addresses {
			if !canonicalAddr(a) {
				v.errf(fmt.Sprintf("%s/dns/addresses/%d", p, j), "invalid_address", "%q is not a canonical IP literal", a)
			}
		}
	case ProtocolTLS:
		if o.EndpointID == "" {
			v.errf(p+"/endpoint_id", "required", "a TLS attempt requires an endpoint")
		}
		if o.TLS == nil {
			return
		}
		n := o.TLS.Negotiated
		if observed && n == nil {
			v.errf(p+"/tls/negotiated", "required", "an observed TLS attempt records the negotiated result")
		}
		if !observed && n != nil {
			// Invariant 4: only observed attempts carry negotiated values.
			v.errf(p+"/tls/negotiated", "unexpected_field", "state %q cannot carry negotiated values", o.State)
		}
		if n == nil {
			return
		}
		if n.Version.Code == 0 {
			v.errf(p+"/tls/negotiated/version", "required", "negotiated version is missing")
		}
		if n.CipherSuite.Code == 0 {
			v.errf(p+"/tls/negotiated/cipher_suite", "required", "negotiated cipher suite is missing")
		}
		if len(n.PeerCertificates) == 0 && !n.Resumed {
			v.errf(p+"/tls/negotiated/peer_certificates", "required", "a full handshake records the presented chain")
		}
		for j, c := range n.PeerCertificates {
			if !certs[c] {
				v.errf(fmt.Sprintf("%s/tls/negotiated/peer_certificates/%d", p, j), "dangling_ref", "certificate %q is not defined", c)
			}
		}
	}
}

func (v *validator) validatePath(p string, t TrustPath, obs map[string]Observation, kinds map[string]string, certs map[string]bool) {
	o, ok := obs[t.ObservationID]
	if !ok {
		v.errf(p+"/observation_id", "dangling_ref", "observation %q is not defined", t.ObservationID)
	}
	if kinds[t.TrustProfileID] != "trust_profile" {
		v.errf(p+"/trust_profile_id", "dangling_ref", "trust profile %q is not defined", t.TrustProfileID)
	}
	v.nonEmpty(p+"/verifier/name", t.Verifier.Name)
	v.nonEmpty(p+"/verifier/version", t.Verifier.Version)
	v.derived(p+"/id", t.ID, TrustPathID(t.ObservationID, t.TrustProfileID, t.Verifier, t.Certificates))
	v.timestamp(p+"/validation_time", t.ValidationTime)
	if len(t.Certificates) == 0 {
		v.errf(p+"/certificates", "required", "a path has at least one certificate")
	}
	for j, c := range t.Certificates {
		if !certs[c] {
			v.errf(fmt.Sprintf("%s/certificates/%d", p, j), "dangling_ref", "certificate %q is not defined", c)
		}
	}
	if ok && o.TLS != nil && o.TLS.Negotiated != nil && len(o.TLS.Negotiated.PeerCertificates) > 0 && len(t.Certificates) > 0 &&
		t.Certificates[0] != o.TLS.Negotiated.PeerCertificates[0] {
		v.errf(p+"/certificates/0", "fact_mismatch", "a path starts at the presented leaf")
	}
	enum(v, p+"/status", PathStatuses, t.Status)
	names := map[string]bool{}
	failed := false
	for j, c := range t.Checks {
		cp := fmt.Sprintf("%s/checks/%d", p, j)
		v.nonEmpty(cp+"/name", c.Name)
		v.unique(cp+"/name", names, c.Name)
		enum(v, cp+"/result", CheckResults, c.Result)
		failed = failed || c.Result == CheckFailed
	}
	if t.Status == PathValid && failed {
		v.errf(p+"/status", "inconsistent_status", "a valid path has no failed checks")
	}
	if t.Status == PathInvalid && !failed {
		v.errf(p+"/status", "inconsistent_status", "an invalid path names at least one failed check")
	}
	for j, l := range t.Limitations {
		v.code(fmt.Sprintf("%s/limitations/%d", p, j), l)
	}
}

// ValidateAssessment checks an assessment. When ev is non-nil it also checks
// the cross-document invariants: the digest and run match, every reference
// resolves, and pass or fail results rest only on positive observations.
func ValidateAssessment(a *Assessment, ev *Evidence) []Issue {
	v := &validator{lenient: newerMinor(a.SchemaVersion)}
	v.version("/", a.SchemaVersion, a.Kind, KindAssessment)
	v.match("/evidence/digest", reDigest, a.Evidence.Digest)
	v.match("/evidence/run_id", reRunID, a.Evidence.RunID)
	v.nonEmpty("/policy/id", a.Policy.ID)
	v.nonEmpty("/policy/version", a.Policy.Version)
	v.match("/policy/digest", reDigest, a.Policy.Digest)
	v.timestamp("/evaluated_at", a.EvaluatedAt)
	if _, err := time.Parse(dateLayout, a.AsOf); err != nil {
		v.errf("/as_of", "invalid_format", "%q is not a YYYY-MM-DD date", a.AsOf)
	}

	var entities map[string]string
	var states map[string]ObservationState
	if ev != nil {
		if d, err := Digest(ev); err != nil || d != a.Evidence.Digest {
			v.errf("/evidence/digest", "digest_mismatch", "assessment does not refer to this evidence document")
		}
		if ev.Run.ID != a.Evidence.RunID {
			v.errf("/evidence/run_id", "fact_mismatch", "run id differs from the evidence document")
		}
		entities, states = evidenceIndex(ev)
	} else {
		v.add(IssueWarning, "/evidence", "cross_document_unchecked", "evidence not supplied; references were not resolved")
	}

	results := map[string]Result{}
	seen := map[string]bool{}
	for i, r := range a.Results {
		p := fmt.Sprintf("/results/%d", i)
		v.unique(p+"/id", seen, r.ID)
		results[r.ID] = r
		v.nonEmpty(p+"/rule_id", r.RuleID)
		v.nonEmpty(p+"/rule_version", r.RuleVersion)
		v.nonEmpty(p+"/rationale", r.Rationale)
		if len(r.Subjects) == 0 {
			v.errf(p+"/subjects", "required", "a result has at least one subject")
		}
		v.derived(p+"/id", r.ID, ResultID(r.RuleID, r.RuleVersion, r.Subjects))
		enum(v, p+"/outcome", Outcomes, r.Outcome)
		decisive := r.Outcome == OutcomePass || r.Outcome == OutcomeFail
		if !decisive && r.Reason == nil && slices.Contains(Outcomes, r.Outcome) {
			v.errf(p+"/reason", "required", "outcome %q requires a reason", r.Outcome)
		}
		if r.Reason != nil {
			v.code(p+"/reason/code", r.Reason.Code)
		}
		// Invariant 6: no pass (or fail) without positive evidence.
		if decisive && !slices.ContainsFunc(r.EvidenceRefs, func(s string) bool { return strings.HasPrefix(s, PrefixObservation) }) {
			v.errf(p+"/evidence_refs", "missing_evidence", "outcome %q requires at least one observation reference", r.Outcome)
		}
		if entities == nil {
			continue
		}
		for j, s := range r.Subjects {
			if _, ok := entities[s]; !ok {
				v.errf(fmt.Sprintf("%s/subjects/%d", p, j), "dangling_ref", "%q is not in the evidence", s)
			}
		}
		for j, ref := range r.EvidenceRefs {
			rp := fmt.Sprintf("%s/evidence_refs/%d", p, j)
			if _, ok := entities[ref]; !ok {
				v.errf(rp, "dangling_ref", "%q is not in the evidence", ref)
				continue
			}
			if st, isObs := states[ref]; isObs && decisive && !slices.Contains(positiveObsv, st) {
				v.errf(rp, "missing_evidence", "outcome %q cannot rest on an observation in state %q", r.Outcome, st)
			}
		}
	}

	seen = map[string]bool{}
	for i, f := range a.Findings {
		p := fmt.Sprintf("/findings/%d", i)
		v.unique(p+"/id", seen, f.ID)
		v.nonEmpty(p+"/rule_id", f.RuleID)
		v.nonEmpty(p+"/title", f.Title)
		v.nonEmpty(p+"/remediation", f.Remediation)
		if len(f.Subjects) == 0 {
			v.errf(p+"/subjects", "required", "a finding has at least one subject")
		}
		v.derived(p+"/id", f.ID, FindingID(f.RuleID, f.Subjects))
		enum(v, p+"/severity", Severities, f.Severity)
		enum(v, p+"/lifecycle", Lifecycles, f.Lifecycle)
		if f.EffectiveDate != "" {
			if _, err := time.Parse(dateLayout, f.EffectiveDate); err != nil {
				v.errf(p+"/effective_date", "invalid_format", "%q is not a YYYY-MM-DD date", f.EffectiveDate)
			}
		} else if f.Lifecycle == LifecycleAnnounced {
			v.errf(p+"/effective_date", "required", "an announced requirement records its announced effective date")
		}
		if len(f.ResultIDs) == 0 {
			v.errf(p+"/result_ids", "required", "a finding derives from at least one result")
		}
		for j, id := range f.ResultIDs {
			rp := fmt.Sprintf("%s/result_ids/%d", p, j)
			r, ok := results[id]
			switch {
			case !ok:
				v.errf(rp, "dangling_ref", "result %q is not in this assessment", id)
			case r.RuleID != f.RuleID:
				v.errf(rp, "fact_mismatch", "result %q belongs to rule %q", id, r.RuleID)
			case r.Outcome != OutcomeFail && r.Outcome != OutcomeIndeterminate:
				v.errf(rp, "inconsistent_outcome", "findings derive from fail or indeterminate results, not %q", r.Outcome)
			}
		}
	}
	return v.issues
}

// evidenceIndex maps every entity ID in e to its collection, and observation
// IDs to their states.
func evidenceIndex(e *Evidence) (map[string]string, map[string]ObservationState) {
	ids := map[string]string{e.Run.ID: "run"}
	states := map[string]ObservationState{}
	for _, x := range e.Targets {
		ids[x.ID] = "target"
	}
	for _, x := range e.Endpoints {
		ids[x.ID] = "endpoint"
	}
	for _, x := range e.Observations {
		ids[x.ID] = "observation"
		states[x.ID] = x.State
	}
	for _, x := range e.Certificates {
		ids[x.ID] = "certificate"
	}
	for _, x := range e.Keys {
		ids[x.ID] = "key"
	}
	for _, x := range e.Algorithms {
		ids[x.ID] = "algorithm"
	}
	for _, x := range e.TrustProfiles {
		ids[x.ID] = "trust_profile"
	}
	for _, x := range e.TrustPaths {
		ids[x.ID] = "trust_path"
	}
	return ids, states
}
