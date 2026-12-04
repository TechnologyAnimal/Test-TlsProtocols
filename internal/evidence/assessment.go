package evidence

import "time"

// Assessment records what a policy concluded from one evidence document. It
// refers to the evidence by digest and never modifies it. Re-evaluation
// produces a new assessment.
type Assessment struct {
	SchemaVersion string      `json:"schema_version"`
	Kind          Kind        `json:"kind"`
	Evidence      EvidenceRef `json:"evidence"`
	Policy        PolicyRef   `json:"policy"`
	EvaluatedAt   time.Time   `json:"evaluated_at"`
	// AsOf is the calendar date (YYYY-MM-DD, UTC) at which lifecycle dates
	// were compared. Dates are compared at day granularity; no time of day is
	// implied for announced effective dates.
	AsOf     string    `json:"as_of"`
	Results  []Result  `json:"results"`
	Findings []Finding `json:"findings"`
}

// EvidenceRef identifies the evidence an assessment was computed from.
type EvidenceRef struct {
	Digest string `json:"digest"` // Digest(evidence): "sha256:" + 64 hex
	RunID  string `json:"run_id"`
}

// PolicyRef identifies the policy that was evaluated.
type PolicyRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  string `json:"digest"` // "sha256:" + 64 hex
}

// Result is the outcome of one rule for one scope. Its ID does not depend on
// the run, so results can be compared across runs.
type Result struct {
	ID           string   `json:"id"` // ResultID(rule, rule version, subjects)
	RuleID       string   `json:"rule_id"`
	RuleVersion  string   `json:"rule_version"`
	Subjects     []string `json:"subjects"` // evidence entity IDs the result is about (sorted)
	Outcome      Outcome  `json:"outcome"`
	Rationale    string   `json:"rationale"`
	Reason       *Reason  `json:"reason,omitempty"`        // required for indeterminate, not_applicable, not_evaluated
	EvidenceRefs []string `json:"evidence_refs,omitempty"` // entity IDs relied on (sorted); see invariant 6
}

// Finding is an actionable statement derived from one or more results.
type Finding struct {
	ID            string    `json:"id"` // FindingID(rule, subjects); independent of run and rule version
	RuleID        string    `json:"rule_id"`
	ResultIDs     []string  `json:"result_ids"`
	Subjects      []string  `json:"subjects"`
	Severity      Severity  `json:"severity"`
	Lifecycle     Lifecycle `json:"lifecycle"`
	EffectiveDate string    `json:"effective_date,omitempty"` // YYYY-MM-DD; for announced requirements, the announced intended date
	Title         string    `json:"title"`
	Remediation   string    `json:"remediation"`
}

// NewResult returns r with sorted subjects and evidence references and its
// derived ID.
func NewResult(r Result) Result {
	r.Subjects = sortedSet(r.Subjects)
	r.EvidenceRefs = sortedSet(r.EvidenceRefs)
	r.ID = ResultID(r.RuleID, r.RuleVersion, r.Subjects)
	return r
}

// NewFinding returns f with sorted subjects and result IDs and its derived ID.
func NewFinding(f Finding) Finding {
	f.Subjects = sortedSet(f.Subjects)
	f.ResultIDs = sortedSet(f.ResultIDs)
	f.ID = FindingID(f.RuleID, f.Subjects)
	return f
}
