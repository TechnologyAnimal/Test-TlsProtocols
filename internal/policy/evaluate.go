package policy

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// PolicyID and PolicyVersion identify this rule set in assessments.
const (
	PolicyID      = "core"
	PolicyVersion = "0.1.0"
)

// Context is the explicit input to an evaluation besides the evidence.
type Context struct {
	// AsOf is the date lifecycle and validity dates are compared at. Only the
	// UTC calendar date is used; no time of day is implied.
	AsOf time.Time
	// EvaluatedAt is recorded in the assessment. It is supplied, not read from
	// a clock, so evaluation is reproducible.
	EvaluatedAt time.Time
	// ExpiryWarningDays makes CERT-EXPIRY-001 fail (severity low) for a leaf
	// that expires within this many days after the as-of date. 0 means only
	// leaves that expire during the as-of date itself are flagged.
	ExpiryWarningDays int
	// TrustProfiles limits the trust-profile rules to these profile IDs. Nil
	// means every profile in the evidence.
	TrustProfiles []string
}

// Errors returned by Evaluate.
var (
	ErrNoRules         = errors.New("policy: no rules selected")
	ErrInvalidContext  = errors.New("policy: invalid context")
	ErrInvalidEvidence = errors.New("policy: evidence is not valid")
)

// Evaluate applies rules to e. The evidence must validate; e is not modified.
// The returned assessment validates against e.
func Evaluate(e *evidence.Evidence, rules []Rule, c Context) (*evidence.Assessment, error) {
	if len(rules) == 0 {
		return nil, ErrNoRules
	}
	if c.AsOf.IsZero() || c.EvaluatedAt.IsZero() || c.ExpiryWarningDays < 0 || c.ExpiryWarningDays > 3650 {
		return nil, fmt.Errorf("%w: as-of date and evaluation time are required; the expiry window is 0–3650 days", ErrInvalidContext)
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if r.eval == nil || seen[r.ID] {
			return nil, fmt.Errorf("policy: rule %q is unknown or selected twice", r.ID)
		}
		seen[r.ID] = true
	}
	if err := evidence.Err(evidence.Validate(e)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEvidence, err)
	}
	digest, err := evidence.Digest(e)
	if err != nil {
		return nil, err
	}
	ev, err := newEvaluation(e, c)
	if err != nil {
		return nil, err
	}
	pd, err := policyDigest(rules, c)
	if err != nil {
		return nil, err
	}
	a := &evidence.Assessment{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindAssessment,
		Evidence:    evidence.EvidenceRef{Digest: digest, RunID: e.Run.ID},
		Policy:      evidence.PolicyRef{ID: PolicyID, Version: PolicyVersion, Digest: pd},
		EvaluatedAt: c.EvaluatedAt.UTC(), AsOf: ev.asOf,
		Results: []evidence.Result{}, Findings: []evidence.Finding{},
	}
	for i := range rules {
		r := &rules[i]
		bySubjects := map[string]bool{}
		for _, x := range r.eval(ev) {
			res := evidence.NewResult(evidence.Result{RuleID: r.ID, RuleVersion: r.Version, Subjects: x.subjects,
				Outcome: x.outcome, Rationale: x.rationale, Reason: x.reason, EvidenceRefs: x.refs})
			if bySubjects[res.ID] {
				return nil, fmt.Errorf("policy: rule %s produced two results for %v", r.ID, res.Subjects)
			}
			bySubjects[res.ID] = true
			a.Results = append(a.Results, res)
			if res.Outcome != evidence.OutcomeFail && res.Outcome != evidence.OutcomeIndeterminate {
				continue
			}
			a.Findings = append(a.Findings, finding(r, x, res, ev.asOf))
		}
	}
	a = evidence.CanonicalizeAssessment(a)
	if err := evidence.Err(evidence.ValidateAssessment(a, e)); err != nil {
		return nil, fmt.Errorf("policy: internal error, the assessment does not validate: %w", err)
	}
	return a, nil
}

func finding(r *Rule, x result, res evidence.Result, asOf string) evidence.Finding {
	lc, date := r.lifecycleAt(asOf)
	f := evidence.Finding{RuleID: r.ID, ResultIDs: []string{res.ID}, Subjects: res.Subjects,
		Severity: r.Severity, Lifecycle: lc, EffectiveDate: date, Title: r.Title, Remediation: r.Remediation}
	if res.Outcome == evidence.OutcomeIndeterminate {
		// Same severity as a failure: an unknown is never quietly downgraded.
		f.Title = r.Title + ": could not be determined"
		f.Remediation = "Re-scan once the endpoint is reachable and the evidence is complete (see the result's reason). " + r.Remediation
	}
	if x.severity != "" {
		f.Severity = x.severity
	}
	if x.title != "" {
		f.Title = x.title
	}
	if x.lifecycle != "" {
		f.Lifecycle, f.EffectiveDate = x.lifecycle, x.effectiveDate
	}
	return evidence.NewFinding(f)
}

// policyDigest covers the selected rules' metadata and the context parameters
// that change outcomes. The as-of date is recorded in the assessment itself.
func policyDigest(rules []Rule, c Context) (string, error) {
	sorted := slices.Clone(rules)
	slices.SortFunc(sorted, func(a, b Rule) int { return cmp.Compare(a.ID, b.ID) })
	profiles := slices.Sorted(slices.Values(c.TrustProfiles))
	b, err := json.Marshal(struct {
		ID                string   `json:"id"`
		Version           string   `json:"version"`
		Rules             []Rule   `json:"rules"`
		ExpiryWarningDays int      `json:"expiry_warning_days"`
		TrustProfiles     []string `json:"trust_profiles"`
	}{PolicyID, PolicyVersion, sorted, c.ExpiryWarningDays, profiles})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// result is a rule outcome before IDs are derived, with optional overrides for
// the finding derived from it.
type result struct {
	subjects  []string
	outcome   evidence.Outcome
	rationale string
	reason    *evidence.Reason
	refs      []string

	severity      evidence.Severity
	title         string
	lifecycle     evidence.Lifecycle
	effectiveDate string
}

func reason(code string) *evidence.Reason { return &evidence.Reason{Code: code} }

// evaluation indexes one evidence document for the rules.
type evaluation struct {
	e          *evidence.Evidence
	ctx        Context
	asOf       string
	day        time.Time // start of the as-of date, UTC
	certs      map[string]*evidence.Certificate
	keys       map[string]evidence.PublicKey
	algs       map[string]evidence.Algorithm
	pathsByObs map[string][]evidence.TrustPath
	profiles   []evidence.TrustProfile // selected, ordered by ID
	endpoints  []*endpoint             // (target, endpoint) pairs with TLS observations, ordered
	unresolved []*endpoint             // targets with no TLS observation at all (endpoint empty)
}

// endpoint is one target reached at one address: the scope of most results.
// Different server names are different targets, so chains are not mixed.
type endpoint struct {
	target, endpoint string
	obs              []evidence.Observation // TLS observations (for unresolved targets: all of the target's)
}

func (p *endpoint) subjects(extra ...string) []string {
	if p.endpoint == "" {
		return append([]string{p.target}, extra...)
	}
	return append([]string{p.target, p.endpoint}, extra...)
}

func newEvaluation(e *evidence.Evidence, c Context) (*evaluation, error) {
	day := time.Date(c.AsOf.UTC().Year(), c.AsOf.UTC().Month(), c.AsOf.UTC().Day(), 0, 0, 0, 0, time.UTC)
	ev := &evaluation{e: e, ctx: c, asOf: day.Format(dateLayout), day: day,
		certs: map[string]*evidence.Certificate{}, keys: map[string]evidence.PublicKey{},
		algs: map[string]evidence.Algorithm{}, pathsByObs: map[string][]evidence.TrustPath{}}
	for i := range e.Certificates {
		ev.certs[e.Certificates[i].ID] = &e.Certificates[i]
	}
	for _, k := range e.Keys {
		ev.keys[k.ID] = k
	}
	for _, a := range e.Algorithms {
		ev.algs[a.ID] = a
	}
	for _, p := range e.TrustPaths {
		ev.pathsByObs[p.ObservationID] = append(ev.pathsByObs[p.ObservationID], p)
	}
	inEvidence := map[string]evidence.TrustProfile{}
	for _, p := range e.TrustProfiles {
		inEvidence[p.ID] = p
	}
	if c.TrustProfiles == nil {
		ev.profiles = slices.Clone(e.TrustProfiles)
	} else {
		for _, id := range slices.Compact(slices.Sorted(slices.Values(c.TrustProfiles))) {
			p, ok := inEvidence[id]
			if !ok {
				return nil, fmt.Errorf("%w: trust profile %q is not in the evidence", ErrInvalidContext, id)
			}
			ev.profiles = append(ev.profiles, p)
		}
	}
	slices.SortFunc(ev.profiles, func(a, b evidence.TrustProfile) int { return cmp.Compare(a.ID, b.ID) })

	pairs := map[[2]string]*endpoint{}
	byTarget := map[string][]evidence.Observation{}
	for _, o := range e.Observations {
		byTarget[o.TargetID] = append(byTarget[o.TargetID], o)
		if o.Protocol != evidence.ProtocolTLS || o.EndpointID == "" {
			continue
		}
		k := [2]string{o.TargetID, o.EndpointID}
		if pairs[k] == nil {
			pairs[k] = &endpoint{target: o.TargetID, endpoint: o.EndpointID}
			ev.endpoints = append(ev.endpoints, pairs[k])
		}
		pairs[k].obs = append(pairs[k].obs, o)
	}
	slices.SortFunc(ev.endpoints, func(a, b *endpoint) int {
		return cmp.Or(cmp.Compare(a.target, b.target), cmp.Compare(a.endpoint, b.endpoint))
	})
	for _, p := range ev.endpoints {
		slices.SortFunc(p.obs, func(a, b evidence.Observation) int { return cmp.Compare(a.ID, b.ID) })
	}
	hasTLS := map[string]bool{}
	for _, p := range ev.endpoints {
		hasTLS[p.target] = true
	}
	for _, t := range e.Targets {
		if !hasTLS[t.ID] {
			obs := byTarget[t.ID]
			slices.SortFunc(obs, func(a, b evidence.Observation) int { return cmp.Compare(a.ID, b.ID) })
			ev.unresolved = append(ev.unresolved, &endpoint{target: t.ID, obs: obs})
		}
	}
	slices.SortFunc(ev.unresolved, func(a, b *endpoint) int { return cmp.Compare(a.target, b.target) })
	return ev, nil
}

// each runs f for every endpoint and adds an indeterminate result for every
// target that has no TLS observation (for example a DNS failure), so a target
// that could not be scanned never disappears from the assessment.
func (ev *evaluation) each(f func(p *endpoint) []result) []result {
	var out []result
	for _, p := range ev.endpoints {
		out = append(out, f(p)...)
	}
	for _, p := range ev.unresolved {
		out = append(out, result{subjects: p.subjects(), outcome: evidence.OutcomeIndeterminate,
			rationale: "No TLS attempt was made for this target" + statesSuffix(p.obs) + ".",
			reason:    reason("evidence_unavailable"), refs: obsIDs(p.obs)})
	}
	return out
}

// observed returns the observations that completed a handshake.
func observed(obs []evidence.Observation) []evidence.Observation {
	var out []evidence.Observation
	for _, o := range obs {
		if o.State == evidence.StateObserved && o.TLS != nil && o.TLS.Negotiated != nil {
			out = append(out, o)
		}
	}
	return out
}

func withProfile(obs []evidence.Observation, profiles ...string) []evidence.Observation {
	var out []evidence.Observation
	for _, o := range obs {
		if slices.Contains(profiles, o.Profile) {
			out = append(out, o)
		}
	}
	return out
}

func obsIDs(obs []evidence.Observation) []string {
	out := make([]string, len(obs))
	for i, o := range obs {
		out[i] = o.ID
	}
	return out
}

// statesSuffix summarizes observation states and reasons, e.g.
// " (states: unreachable/connect_refused ×2)".
func statesSuffix(obs []evidence.Observation) string {
	if len(obs) == 0 {
		return ""
	}
	counts := map[string]int{}
	for _, o := range obs {
		k := string(o.State)
		if o.Reason != nil {
			k += "/" + o.Reason.Code
		}
		counts[k]++
	}
	keys := slices.Sorted(maps.Keys(counts))
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k
		if counts[k] > 1 {
			parts[i] += fmt.Sprintf(" ×%d", counts[k])
		}
	}
	return " (states: " + strings.Join(parts, ", ") + ")"
}

// noHandshake is the indeterminate result for an endpoint where nothing was
// observed.
func noHandshake(p *endpoint, extraSubjects ...string) result {
	return result{subjects: p.subjects(extraSubjects...), outcome: evidence.OutcomeIndeterminate,
		rationale: "No TLS handshake was observed for this endpoint" + statesSuffix(p.obs) + ".",
		reason:    reason("evidence_unavailable"), refs: obsIDs(p.obs)}
}

// leaves maps each presented leaf certificate to the observed handshakes
// that presented it.
func leaves(obs []evidence.Observation) (ids []string, by map[string][]evidence.Observation) {
	by = map[string][]evidence.Observation{}
	for _, o := range observed(obs) {
		if pc := o.TLS.Negotiated.PeerCertificates; len(pc) > 0 {
			if by[pc[0]] == nil {
				ids = append(ids, pc[0])
			}
			by[pc[0]] = append(by[pc[0]], o)
		}
	}
	slices.Sort(ids)
	return ids, by
}

// keyAlgorithm returns the key algorithm of a certificate, if recorded.
func (ev *evaluation) keyAlgorithm(certID string) (evidence.PublicKey, evidence.Algorithm, bool) {
	c, ok := ev.certs[certID]
	if !ok {
		return evidence.PublicKey{}, evidence.Algorithm{}, false
	}
	k, ok := ev.keys[c.KeyID]
	if !ok {
		return evidence.PublicKey{}, evidence.Algorithm{}, false
	}
	a, ok := ev.algs[k.AlgorithmID]
	if !ok {
		a, ok = evidence.KnownAlgorithm(k.AlgorithmID)
	}
	return k, a, ok
}

// algRef returns id when it is an entity of the evidence (so it may be cited),
// else nothing.
func (ev *evaluation) algRef(id string) []string {
	if _, ok := ev.algs[id]; ok {
		return []string{id}
	}
	return nil
}

// cn returns a short human label for a certificate.
func (ev *evaluation) label(certID string) string {
	if c, ok := ev.certs[certID]; ok && c.Subject != "" {
		return c.Subject
	}
	return certID
}

const p256 = "alg:ec:p-256"
