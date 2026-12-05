// Package policy evaluates typed rules against an evidence document and
// produces an assessment (ADR-004, docs/specifications/policy.md).
//
// Evaluation is a pure function of the evidence, the selected rules and an
// explicit context (as-of date, evaluation time, trust profiles, expiry
// window). It performs no network access and executes nothing from its
// inputs. Missing or ambiguous evidence never yields pass. Outcomes state
// readiness or exposure against a cited source; they never claim compliance,
// FIPS validation or a browser's behaviour.
package policy

import (
	"cmp"
	"slices"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Source is a citation for a rule. Date is YYYY-MM-DD, or YYYY-MM when the
// source gives only a month.
type Source struct {
	Title string `json:"title"`
	URL   string `json:"url"`
	Date  string `json:"date"`
}

// Rule is a typed rule with versioned metadata. Rules are defined in this
// package only; their logic is Go code, not data.
type Rule struct {
	ID      string `json:"id"`
	Version string `json:"version"` // semver; bump on any semantic change
	Title   string `json:"title"`
	// Lifecycle and EffectiveDate describe the requirement. For an announced
	// requirement EffectiveDate is the announced intended date. When
	// BecomesEffective is set, findings are labelled effective once the as-of
	// date reaches EffectiveDate (fixed dates in published documents); an
	// announced intent (Chrome) stays announced.
	Lifecycle        evidence.Lifecycle `json:"lifecycle"`
	EffectiveDate    string             `json:"effective_date,omitempty"`
	BecomesEffective bool               `json:"becomes_effective,omitempty"`
	Severity         evidence.Severity  `json:"severity"`
	// Advisory results do not gate unless the operator selects them.
	Advisory bool `json:"advisory,omitempty"`
	// OptIn rules are not in DefaultRules and run only when selected.
	OptIn       bool     `json:"opt_in,omitempty"`
	Sources     []Source `json:"sources"`
	Requires    string   `json:"requires"`
	Remediation string   `json:"remediation"`

	eval func(*evaluation) []result
}

// lifecycleAt returns the finding lifecycle and date at the given as-of date.
func (r *Rule) lifecycleAt(asOf string) (evidence.Lifecycle, string) {
	if r.BecomesEffective && r.EffectiveDate != "" && asOf >= r.EffectiveDate {
		return evidence.LifecycleEffective, r.EffectiveDate
	}
	return r.Lifecycle, r.EffectiveDate
}

// Rules returns every rule, in ID order. The slice and its elements are
// copies.
func Rules() []Rule {
	out := make([]Rule, len(registry))
	for i, r := range registry {
		out[i] = *r
		out[i].Sources = slices.Clone(r.Sources)
	}
	slices.SortFunc(out, func(a, b Rule) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// DefaultRules returns the rules that run unless the operator selects others:
// every rule that is not opt-in.
func DefaultRules() []Rule {
	return slices.DeleteFunc(Rules(), func(r Rule) bool { return r.OptIn })
}

// Select returns the named rules, or an error naming an unknown ID.
func Select(ids ...string) ([]Rule, error) {
	all := Rules()
	var out []Rule
	for _, id := range ids {
		i := slices.IndexFunc(all, func(r Rule) bool { return r.ID == id })
		if i < 0 {
			return nil, &UnknownRuleError{ID: id}
		}
		out = append(out, all[i])
	}
	return out, nil
}

// UnknownRuleError reports a rule ID that does not exist.
type UnknownRuleError struct{ ID string }

func (e *UnknownRuleError) Error() string { return "policy: unknown rule " + e.ID }

const dateLayout = time.DateOnly

// Source citations shared by several rules.
var (
	srcChrome = Source{Title: "Google: Keeping HTTPS connections safe in Chrome (announcement)",
		URL: "https://blog.google/security/keeping-https-connections-safe-in-chrome/", Date: "2026-12-03"}
	srcIR8547 = Source{Title: "NIST IR 8547 (final), Transition to Post-Quantum Cryptography Standards, Tables 2 and 4",
		URL: "https://csrc.nist.gov/pubs/ir/8547/final", Date: "2026-10"}
	srcM2615 = Source{Title: "OMB M-26-15, Execution of the Migration to Post-Quantum Cryptography",
		URL: "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf", Date: "2026-06-24"}
	srcFIPS203 = Source{Title: "FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard",
		URL: "https://csrc.nist.gov/pubs/fips/203/final", Date: "2024-08-13"}
	srcRFC8996 = Source{Title: "RFC 8996, Deprecating TLS 1.0 and TLS 1.1",
		URL: "https://www.rfc-editor.org/rfc/rfc8996", Date: "2021-03"}
	srcRFC5280Validity = Source{Title: "RFC 5280 §4.1.2.5, Validity",
		URL: "https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5", Date: "2008-05"}
	srcRFC5280Path = Source{Title: "RFC 5280 §6, Certification Path Validation",
		URL: "https://www.rfc-editor.org/rfc/rfc5280#section-6", Date: "2008-05"}
	srcRFC9525 = Source{Title: "RFC 9525, Service Identity in TLS",
		URL: "https://www.rfc-editor.org/rfc/rfc9525", Date: "2023-11"}
)

// The rule registry. Logic lives in the rules_*.go files.
var registry = []*Rule{
	{ID: "CERT-EXPIRY-001", Version: "1.0.0", Title: "Leaf certificate is valid at the as-of date",
		Lifecycle: evidence.LifecycleEffective, Severity: evidence.SeverityHigh, Sources: []Source{srcRFC5280Validity},
		Requires:    "observed TLS handshakes with a presented leaf certificate",
		Remediation: "Renew the certificate and deploy it on every address and server name that serves it, then re-scan.",
		eval:        evalCertExpiry},
	{ID: "CERT-NAME-001", Version: "1.0.0", Title: "Leaf certificate matches the expected identity",
		Lifecycle: evidence.LifecycleEffective, Severity: evidence.SeverityHigh, Sources: []Source{srcRFC9525},
		Requires:    "observed TLS handshakes with a presented leaf and a requested server name (SNI)",
		Remediation: "Serve a certificate whose subject alternative names cover the requested name, or correct the expected name, then re-scan.",
		eval:        evalCertName},
	{ID: "CERT-TRUST-001", Version: "1.0.0", Title: "A valid path exists under a named trust profile",
		Lifecycle: evidence.LifecycleEffective, Severity: evidence.SeverityHigh, Sources: []Source{srcRFC5280Path},
		Requires:    "trust paths for observed handshakes under at least one trust profile",
		Remediation: "Serve the complete chain (leaf and intermediates) to an anchor of the named profile, with a valid leaf for the requested name, then re-scan.",
		eval:        evalCertTrust},
	{ID: "CHROME-P256-CA-001", Version: "1.0.0", Title: "Constructed Chrome Root Store path has an ECDSA P-256 CA key",
		Lifecycle: evidence.LifecycleAnnounced, EffectiveDate: "2027-03-15", Severity: evidence.SeverityHigh, Sources: []Source{srcChrome},
		Requires: "trust paths under the Chrome Root Store reference dataset for observed handshakes",
		Remediation: "Coordinate with the CA or hosting provider to obtain a chain whose CA keys are not ECDSA P-256 (Chrome suggests a \"CNSA 1.0 compliant\" CA). " +
			"Deploy it on every ingress, address and server name, then re-scan under comparable trust inputs. P-384 and RSA are not quantum-safe; do not assume auto-renewal has changed the path.",
		eval: evalChromeP256CA},
	{ID: "CHROME-P256-LEAF-002", Version: "1.0.0", Title: "Leaf certificate key is ECDSA P-256 (advisory)",
		Lifecycle: evidence.LifecycleEffective, Severity: evidence.SeverityInfo, Advisory: true, Sources: []Source{srcChrome},
		Requires:    "observed TLS handshakes with a presented leaf certificate",
		Remediation: "Chrome strongly encourages migrating leaf keys away from ECDSA P-256 as well; plan it with the CA change. No leaf distrust is announced.",
		eval:        evalChromeP256Leaf},
	{ID: "IR8547-ALG-001", Version: "1.0.0", Title: "Quantum-vulnerable key establishment or authentication (NIST IR 8547 timeline)",
		Lifecycle: evidence.LifecycleAnnounced, EffectiveDate: "2031-01-01", BecomesEffective: true, Severity: evidence.SeverityMedium,
		Advisory: true, OptIn: true, Sources: []Source{srcIR8547},
		Requires: "observed TLS handshakes: negotiated group and presented certificates",
		Remediation: "Plan migration to ML-KEM (hybrid key establishment first) and ML-DSA certificates before the IR 8547 deprecation date (after 2030); " +
			"quantum-vulnerable algorithms are disallowed after 2035. This is readiness against the cited source, not compliance.",
		eval: evalIR8547},
	{ID: "PQC-KEX-001", Version: "1.0.0", Title: "Post-quantum (hybrid or ML-KEM) key establishment observed",
		Lifecycle: evidence.LifecycleEffective, Severity: evidence.SeverityLow, Sources: []Source{srcFIPS203},
		Requires:    "observed TLS 1.3 handshakes with a negotiated group",
		Remediation: "Enable a standardized hybrid group (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) on the server and every load balancer in front of it, then re-scan.",
		eval:        evalPQCKex},
	{ID: "TLS-LEGACY-001", Version: "1.0.0", Title: "TLS 1.0 and 1.1 are refused",
		Lifecycle: evidence.LifecycleEffective, Severity: evidence.SeverityMedium, Sources: []Source{srcRFC8996},
		Requires:    "attempts with the tls10 and tls11 probe profiles",
		Remediation: "Disable TLS 1.0 and TLS 1.1 on the server and every intermediary, then re-scan.",
		eval:        evalTLSLegacy},
	{ID: "TLS13-SUPPORT-001", Version: "1.0.0", Title: "TLS 1.3 handshake completed (OMB M-26-15)",
		Lifecycle: evidence.LifecycleAnnounced, EffectiveDate: "2030-01-02", BecomesEffective: true, Severity: evidence.SeverityMedium,
		Advisory: true, OptIn: true, Sources: []Source{srcM2615},
		Requires:    "an attempt with the tls13 probe profile, or any observed TLS 1.3 handshake",
		Remediation: "Enable TLS 1.3 on the server and every intermediary. This is readiness against the cited memorandum, which binds US federal agencies; it is not compliance.",
		eval:        evalTLS13},
}
