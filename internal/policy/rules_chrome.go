package policy

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// chromeRootStoreName is chain.ChromeRootStoreName; policy does not import
// chain (a test keeps them equal).
const chromeRootStoreName = "Chrome Root Store"

func (ev *evaluation) chromeProfiles() []evidence.TrustProfile {
	var out []evidence.TrustProfile
	for _, p := range ev.profiles {
		if p.Kind == evidence.TrustReferenceDataset && p.Name == chromeRootStoreName {
			out = append(out, p)
		}
	}
	return out
}

// evalChromeP256CA reports each constructed path to the Chrome Root Store
// reference dataset separately. Subjects are the endpoint and the path's CA
// certificates (not the leaf or the dataset version), so a finding persists
// across leaf renewals and dataset updates while the CA chain is unchanged.
func evalChromeP256CA(ev *evaluation) []result {
	crs := ev.chromeProfiles()
	return ev.each(func(p *endpoint) []result {
		if len(crs) == 0 {
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeNotEvaluated,
				rationale: "The Chrome Root Store reference dataset was not a selected trust profile.",
				reason:    reason("chrome_profile_absent"), refs: obsIDs(p.obs)}}
		}
		obs := withChain(observed(p.obs))
		if len(obs) == 0 {
			return []result{noHandshake(p)}
		}
		type acc struct {
			cas      []string
			affected []string
			refs     []string
			anchor   string
		}
		byChain := map[string]*acc{}
		var incomplete, unrelated, missing []evidence.Observation
		var incompleteRefs []string
		for _, o := range obs {
			for _, tp := range crs {
				paths := ev.paths(o.ID, tp.ID)
				if len(paths) == 0 {
					missing = append(missing, o)
					continue
				}
				for _, x := range paths {
					if len(x.Certificates) < 2 || slices.Contains(x.Limitations, "path_not_constructed") {
						incompleteRefs = append(incompleteRefs, x.ID, tp.ID)
						if ev.chainEndsOutside(o, x) {
							unrelated = append(unrelated, o)
						} else {
							incomplete = append(incomplete, o)
						}
						continue
					}
					cas := x.Certificates[1:]
					key := strings.Join(cas, ",")
					a := byChain[key]
					if a == nil {
						a = &acc{cas: cas, anchor: cas[len(cas)-1]}
						for _, id := range cas {
							if k, _, ok := ev.keyAlgorithm(id); ok && k.AlgorithmID == p256 {
								a.affected = append(a.affected, id)
							}
						}
						byChain[key] = a
					}
					a.refs = append(a.refs, o.ID, x.ID, tp.ID)
				}
			}
		}
		var out []result
		for _, key := range slices.Sorted(maps.Keys(byChain)) {
			a := byChain[key]
			r := result{subjects: p.subjects(a.cas...), refs: append(slices.Clone(a.refs), a.cas...)}
			if len(a.affected) > 0 {
				var who []string
				for _, id := range a.affected {
					role := "intermediate"
					if id == a.anchor {
						role = "anchor"
					}
					who = append(who, fmt.Sprintf("%s (%s)", ev.label(id), role))
				}
				r.outcome = evidence.OutcomeFail
				r.rationale = "A constructed path to the Chrome Root Store reference dataset has CA certificate(s) with ECDSA P-256 keys: " +
					strings.Join(who, "; ") + ". Chrome announced an intent to stop trusting P-256 CA keys as of 2027-03-15 (announced intended date). " +
					"This is exposure, not a prediction of Chrome's behaviour; paths Chrome might build from certificates that were not presented are not considered."
				r.refs = append(r.refs, ev.algRef(p256)...)
			} else {
				r.outcome = evidence.OutcomePass
				r.rationale = "No CA certificate on this constructed path to the Chrome Root Store reference dataset has an ECDSA P-256 key."
			}
			out = append(out, r)
		}
		switch {
		case len(incomplete) > 0:
			out = append(out, result{subjects: p.subjects(), outcome: evidence.OutcomeIndeterminate,
				rationale: "For some handshakes no complete path to the Chrome Root Store reference dataset could be constructed from the presented certificates; " +
					"CA keys on the missing part are unknown (intermediates are not fetched).",
				reason: reason("path_incomplete"), refs: append(obsIDs(incomplete), incompleteRefs...)})
		case len(missing) > 0:
			out = append(out, result{subjects: p.subjects(), outcome: evidence.OutcomeNotEvaluated,
				rationale: "The evidence has no trust paths under the Chrome Root Store reference dataset for some handshakes.",
				reason:    reason("trust_paths_absent"), refs: obsIDs(missing)})
		case len(unrelated) > 0 && len(byChain) == 0:
			out = append(out, result{subjects: p.subjects(), outcome: evidence.OutcomeNotApplicable,
				rationale: "The presented chain is complete to a self-signed root that is not in the Chrome Root Store reference dataset, so no path reaches the dataset. " +
					"Cross-signed alternatives that were not presented are not considered.",
				reason: reason("no_dataset_path"), refs: append(obsIDs(unrelated), incompleteRefs...)})
		}
		return out
	})
}

// chainEndsOutside reports whether a path that could not be built failed only
// for want of an anchor, and the presented chain is itself complete: each
// certificate is signed by the next and the last is a self-signed root. Then
// the chain demonstrably ends at a root the profile does not contain.
func (ev *evaluation) chainEndsOutside(o evidence.Observation, x evidence.TrustPath) bool {
	anchorOnly := false
	for _, c := range x.Checks {
		if c.Result == evidence.CheckFailed {
			if c.Name != "anchor" {
				return false
			}
			anchorOnly = true
		}
	}
	if !anchorOnly {
		return false
	}
	pc := o.TLS.Negotiated.PeerCertificates
	certs := make([]*x509.Certificate, len(pc))
	for i, id := range pc {
		c, err := x509.ParseCertificate(ev.certs[id].DER)
		if err != nil {
			return false
		}
		certs[i] = c
	}
	for i := 0; i+1 < len(certs); i++ {
		if certs[i].CheckSignatureFrom(certs[i+1]) != nil {
			return false
		}
	}
	root := certs[len(certs)-1]
	return len(certs) > 1 && bytes.Equal(root.RawSubject, root.RawIssuer) &&
		root.CheckSignature(root.SignatureAlgorithm, root.RawTBSCertificate, root.Signature) == nil
}
