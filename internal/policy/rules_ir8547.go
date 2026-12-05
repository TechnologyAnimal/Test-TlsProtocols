package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Quantum-vulnerable families in NIST IR 8547 Tables 2 and 4, and the
// post-quantum signature family.
var (
	quantumVulnerable = []string{"RSA", "ECDSA", "EdDSA"}
	pqSignature       = "ML-DSA"
)

// minRSABits is 112 bits of classical security (SP 800-57 Part 1).
const minRSABits = 2048

const ir8547Dates = "deprecated after 2030 (from 2031-01-01) and disallowed after 2035 (from 2036-01-01)"

// evalIR8547 reports readiness against the IR 8547 transition timeline: one
// result for key establishment per endpoint and one per presented
// certificate (key and signature algorithm).
func evalIR8547(ev *evaluation) []result {
	return ev.each(func(p *endpoint) []result {
		obs := observed(p.obs)
		if len(obs) == 0 {
			return []result{noHandshake(p)}
		}
		out := []result{ev.ir8547Kex(p, obs)}
		var certIDs []string
		by := map[string][]evidence.Observation{}
		for _, o := range obs {
			for _, id := range o.TLS.Negotiated.PeerCertificates {
				if by[id] == nil {
					certIDs = append(certIDs, id)
				}
				by[id] = append(by[id], o)
			}
		}
		slices.Sort(certIDs)
		for _, id := range certIDs {
			out = append(out, ev.ir8547Cert(p, id, by[id]))
		}
		return out
	})
}

func (ev *evaluation) ir8547Kex(p *endpoint, obs []evidence.Observation) result {
	labels := map[kexClass][]string{}
	var algs []string
	for _, o := range obs {
		c, label, id := classifyKex(o.TLS.Negotiated)
		labels[c] = append(labels[c], fmt.Sprintf("%s in profile %s", label, o.Profile))
		algs = append(algs, ev.algRef(id)...)
	}
	list := func(c kexClass) string {
		return strings.Join(slices.Compact(slices.Sorted(slices.Values(labels[c]))), "; ")
	}
	r := result{subjects: p.subjects(), refs: append(obsIDs(obs), algs...)}
	switch {
	case len(labels[kexClassical]) > 0:
		r.outcome = evidence.OutcomeFail
		r.rationale = "Quantum-vulnerable key establishment was negotiated: " + list(kexClassical) + ". NIST IR 8547 lists it as " + ir8547Dates +
			". This is readiness against the cited source, not compliance."
		r.title = "Quantum-vulnerable key establishment (NIST IR 8547 timeline)"
	case len(labels[kexUnknown]) > 0:
		r.outcome, r.reason = evidence.OutcomeIndeterminate, reason("algorithm_unknown")
		r.rationale = "Key establishment could not be classified: " + list(kexUnknown) + "."
	default:
		r.outcome = evidence.OutcomePass
		r.rationale = "Every observed handshake used post-quantum key establishment: " + list(kexPQ) + "."
	}
	return r
}

func (ev *evaluation) ir8547Cert(p *endpoint, id string, obs []evidence.Observation) result {
	r := result{subjects: p.subjects(id), refs: append(obsIDs(obs), id)}
	c := ev.certs[id]
	k, keyAlg, keyOK := ev.keyAlgorithm(id)
	sigAlg, sigOK := ev.algs[c.SignatureAlgorithmID]
	if !sigOK {
		sigAlg, sigOK = evidence.KnownAlgorithm(c.SignatureAlgorithmID)
	}
	r.refs = append(r.refs, ev.algRef(k.AlgorithmID)...)
	r.refs = append(r.refs, ev.algRef(c.SignatureAlgorithmID)...)
	who := ev.label(id)
	switch {
	case !keyOK || !sigOK || keyAlg.Family == "" || sigAlg.Family == "":
		r.outcome, r.reason = evidence.OutcomeIndeterminate, reason("algorithm_unknown")
		r.rationale = fmt.Sprintf("The key or signature algorithm of %s is not recognized.", who)
	case keyAlg.Family == "RSA" && k.Size > 0 && k.Size < minRSABits:
		r.outcome = evidence.OutcomeFail
		r.rationale = fmt.Sprintf("%s has a %d-bit RSA key, below current minimums (112 bits of security); the IR 8547 dates do not apply to it.", who, k.Size)
		r.title, r.severity = "Certificate key below current minimums", evidence.SeverityHigh
		r.lifecycle = evidence.LifecycleEffective
	case slices.Contains(quantumVulnerable, keyAlg.Family) || slices.Contains(quantumVulnerable, sigAlg.Family):
		var parts []string
		if slices.Contains(quantumVulnerable, keyAlg.Family) {
			parts = append(parts, "key "+keyAlg.Name)
		}
		if slices.Contains(quantumVulnerable, sigAlg.Family) {
			parts = append(parts, "signature "+sigAlg.Name)
		}
		r.outcome = evidence.OutcomeFail
		r.rationale = fmt.Sprintf("%s has a quantum-vulnerable %s. NIST IR 8547 lists these as %s. "+
			"This is readiness against the cited source, not compliance.", who, strings.Join(parts, " and "), ir8547Dates)
		r.title = "Quantum-vulnerable certificate algorithm (NIST IR 8547 timeline)"
	case keyAlg.Family == pqSignature && sigAlg.Family == pqSignature:
		r.outcome = evidence.OutcomePass
		r.rationale = fmt.Sprintf("%s uses %s with a %s signature.", who, keyAlg.Name, sigAlg.Name)
	default:
		r.outcome, r.reason = evidence.OutcomeIndeterminate, reason("algorithm_unknown")
		r.rationale = fmt.Sprintf("%s uses %s with a %s signature, which this rule does not classify.", who, keyAlg.Name, sigAlg.Name)
	}
	return r
}
