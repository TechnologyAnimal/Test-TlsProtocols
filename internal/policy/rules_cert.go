package policy

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// evalCertExpiry compares each presented leaf's validity with the as-of date at
// day granularity: expired when it ended before the date began, not yet valid
// when it starts after the date ends, and "expires soon" (severity low) when
// it ends within the warning window, which includes the as-of date itself.
func evalCertExpiry(ev *evaluation) []result {
	start := ev.day
	end := start.AddDate(0, 0, 1)
	warnEnd := start.AddDate(0, 0, ev.ctx.ExpiryWarningDays+1)
	return ev.each(func(p *endpoint) []result {
		ids, by := leaves(p.obs)
		if len(ids) == 0 {
			return []result{noHandshake(p)}
		}
		var out []result
		for _, id := range ids {
			c := ev.certs[id]
			r := result{subjects: p.subjects(id), refs: append(obsIDs(by[id]), id)}
			na, nb := c.NotAfter.UTC().Format(time.RFC3339), c.NotBefore.UTC().Format(time.RFC3339)
			switch {
			case c.NotAfter.Before(start):
				r.outcome, r.rationale = evidence.OutcomeFail, fmt.Sprintf("The leaf expired at %s, before the as-of date %s.", na, ev.asOf)
				r.title = "Leaf certificate expired"
			case !c.NotBefore.Before(end):
				r.outcome, r.rationale = evidence.OutcomeFail, fmt.Sprintf("The leaf is not valid until %s, after the as-of date %s.", nb, ev.asOf)
				r.title = "Leaf certificate not yet valid"
			case c.NotAfter.Before(warnEnd):
				r.outcome = evidence.OutcomeFail
				r.rationale = fmt.Sprintf("The leaf expires at %s, within %d day(s) of the as-of date %s.", na, ev.ctx.ExpiryWarningDays, ev.asOf)
				r.reason, r.severity, r.title = reason("expires_within_window"), evidence.SeverityLow, "Leaf certificate expires soon"
			default:
				r.outcome, r.rationale = evidence.OutcomePass, fmt.Sprintf("The leaf is valid from %s to %s, which covers the as-of date %s and the %d-day warning window.", nb, na, ev.asOf, ev.ctx.ExpiryWarningDays)
			}
			out = append(out, r)
		}
		return out
	})
}

// evalCertName checks each presented leaf against the server name the probe
// requested (SNI). With no requested name there is no expected identity.
func evalCertName(ev *evaluation) []result {
	return ev.each(func(p *endpoint) []result {
		ids, by := leaves(p.obs)
		if len(ids) == 0 {
			return []result{noHandshake(p)}
		}
		var out []result
		for _, id := range ids {
			r := result{subjects: p.subjects(id), refs: append(obsIDs(by[id]), id)}
			var names []string
			for _, o := range by[id] {
				if n := o.TLS.Requested.ServerName; n != "" {
					names = append(names, n)
				}
			}
			names = slices.Compact(slices.Sorted(slices.Values(names)))
			cert, err := x509.ParseCertificate(ev.certs[id].DER)
			switch {
			case len(names) == 0:
				r.outcome, r.reason = evidence.OutcomeNotEvaluated, reason("no_expected_identity")
				r.rationale = "No server name was requested, so there is no expected identity to verify."
			case err != nil:
				r.outcome, r.reason = evidence.OutcomeIndeterminate, reason("certificate_unparseable")
				r.rationale = "The leaf could not be parsed for name matching."
			default:
				var bad []string
				for _, n := range names {
					if cert.VerifyHostname(n) != nil {
						bad = append(bad, n)
					}
				}
				if len(bad) > 0 {
					r.outcome = evidence.OutcomeFail
					r.rationale = fmt.Sprintf("The leaf is not valid for the requested name %s.", quoteList(bad))
				} else {
					r.outcome = evidence.OutcomePass
					r.rationale = fmt.Sprintf("The leaf is valid for the requested name %s.", quoteList(names))
				}
			}
			out = append(out, r)
		}
		return out
	})
}

func quoteList(s []string) string {
	q := make([]string, len(s))
	for i, x := range s {
		q[i] = fmt.Sprintf("%q", x)
	}
	return strings.Join(q, ", ")
}

// evalCertTrust: per endpoint and selected trust profile, pass when every
// observed handshake has a valid constructed path; fail when one has only
// invalid paths; indeterminate when one has only incomplete paths.
func evalCertTrust(ev *evaluation) []result {
	return ev.each(func(p *endpoint) []result {
		if len(ev.profiles) == 0 {
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeNotEvaluated,
				rationale: "No trust profile was selected or present in the evidence.", reason: reason("no_trust_profile"), refs: obsIDs(p.obs)}}
		}
		var out []result
		obs := withChain(observed(p.obs))
		for _, tp := range ev.profiles {
			if len(obs) == 0 {
				out = append(out, noHandshake(p, tp.ID))
				continue
			}
			var invalid, incomplete, missing []string
			refs := []string{tp.ID}
			for _, o := range obs {
				paths := ev.paths(o.ID, tp.ID)
				refs = append(refs, o.ID)
				for _, x := range paths {
					refs = append(refs, x.ID)
				}
				switch best := bestStatus(paths); best {
				case "":
					missing = append(missing, o.Profile)
				case evidence.PathInvalid:
					invalid = append(invalid, fmt.Sprintf("profile %s: %s", o.Profile, failedChecks(paths)))
				case evidence.PathIndeterminate:
					incomplete = append(incomplete, o.Profile)
				}
			}
			r := result{subjects: p.subjects(tp.ID), refs: refs}
			name := fmt.Sprintf("%q (%s)", tp.Name, tp.Kind)
			switch {
			case len(invalid) > 0:
				r.outcome = evidence.OutcomeFail
				r.rationale = fmt.Sprintf("Every path under trust profile %s failed a check (%s).", name, strings.Join(invalid, "; "))
			case len(incomplete) > 0:
				r.outcome, r.reason = evidence.OutcomeIndeterminate, reason("path_incomplete")
				r.rationale = fmt.Sprintf("No path to an anchor of trust profile %s could be constructed from the presented certificates (probe profiles: %s); intermediates are not fetched.", name, strings.Join(incomplete, ", "))
			case len(missing) > 0:
				r.outcome, r.reason = evidence.OutcomeNotEvaluated, reason("trust_paths_absent")
				r.rationale = fmt.Sprintf("The evidence has no trust paths under %s for some handshakes (probe profiles: %s).", name, strings.Join(missing, ", "))
			default:
				r.outcome = evidence.OutcomePass
				r.rationale = fmt.Sprintf("crypto/x509 constructed a valid path to an anchor of trust profile %s for every observed handshake. This is not a prediction of any browser's behaviour.", name)
			}
			out = append(out, r)
		}
		return out
	})
}

func withChain(obs []evidence.Observation) []evidence.Observation {
	return slices.DeleteFunc(slices.Clone(obs), func(o evidence.Observation) bool { return len(o.TLS.Negotiated.PeerCertificates) == 0 })
}

func (ev *evaluation) paths(obsID, profileID string) []evidence.TrustPath {
	var out []evidence.TrustPath
	for _, x := range ev.pathsByObs[obsID] {
		if x.TrustProfileID == profileID {
			out = append(out, x)
		}
	}
	return out
}

// bestStatus is valid if any path is valid, else indeterminate if any is,
// else invalid; "" when there are no paths.
func bestStatus(paths []evidence.TrustPath) evidence.PathStatus {
	var best evidence.PathStatus
	rank := map[evidence.PathStatus]int{"": 0, evidence.PathInvalid: 1, evidence.PathIndeterminate: 2, evidence.PathValid: 3}
	for _, x := range paths {
		if rank[x.Status] > rank[best] {
			best = x.Status
		}
	}
	return best
}

func failedChecks(paths []evidence.TrustPath) string {
	var names []string
	for _, x := range paths {
		for _, c := range x.Checks {
			if c.Result == evidence.CheckFailed {
				names = append(names, c.Name)
			}
		}
	}
	return "failed: " + strings.Join(slices.Compact(slices.Sorted(slices.Values(names))), ", ")
}

// evalChromeP256Leaf is advisory: Chrome encourages, but has not announced a
// distrust of, P-256 leaf keys.
func evalChromeP256Leaf(ev *evaluation) []result {
	return ev.each(func(p *endpoint) []result {
		ids, by := leaves(p.obs)
		if len(ids) == 0 {
			return []result{noHandshake(p)}
		}
		var out []result
		for _, id := range ids {
			r := result{subjects: p.subjects(id), refs: append(obsIDs(by[id]), id)}
			k, a, ok := ev.keyAlgorithm(id)
			switch {
			case !ok:
				r.outcome, r.reason = evidence.OutcomeIndeterminate, reason("algorithm_unknown")
				r.rationale = "The leaf's key algorithm is not recorded."
			case k.AlgorithmID == p256:
				r.outcome = evidence.OutcomeFail
				r.rationale = "The leaf key is ECDSA P-256. Chrome strongly encourages migration but has not announced a leaf distrust."
				r.refs = append(r.refs, ev.algRef(p256)...)
			default:
				r.outcome = evidence.OutcomePass
				r.rationale = fmt.Sprintf("The leaf key is %s, not ECDSA P-256.", a.Name)
			}
			out = append(out, r)
		}
		return out
	})
}
