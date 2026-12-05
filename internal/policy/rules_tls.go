package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Probe profile names (internal/probe). Policy reads them from evidence; it
// does not import the probe.
const (
	profileTLS10 = "tls10"
	profileTLS11 = "tls11"
	profileTLS13 = "tls13"
)

const (
	versionTLS13 = 0x0304
)

var legacyVersions = map[uint16]string{0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1"}

// evalTLSLegacy: fail when TLS 1.0 or 1.1 was negotiated; pass only when both
// pinned offers were refused with a protocol-version alert.
func evalTLSLegacy(ev *evaluation) []result {
	return ev.each(func(p *endpoint) []result {
		var negotiated []evidence.Observation
		var names []string
		for _, o := range observed(p.obs) {
			if n, ok := legacyVersions[o.TLS.Negotiated.Version.Code]; ok {
				negotiated = append(negotiated, o)
				names = append(names, fmt.Sprintf("%s (profile %s)", n, o.Profile))
			}
		}
		if len(negotiated) > 0 {
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeFail,
				rationale: "A legacy protocol version was negotiated: " + strings.Join(slices.Compact(slices.Sorted(slices.Values(names))), ", ") + ".",
				refs:      obsIDs(negotiated)}}
		}
		var missing []string
		var all []evidence.Observation
		allRejected, scannerBlocked := true, false
		for _, prof := range []string{profileTLS10, profileTLS11} {
			obs := withProfile(p.obs, prof)
			if len(obs) == 0 {
				missing = append(missing, prof)
			}
			all = append(all, obs...)
			for _, o := range obs {
				allRejected = allRejected && o.State == evidence.StateRejected
				scannerBlocked = scannerBlocked || o.State == evidence.StateUnsupportedByScanner
			}
		}
		switch {
		case len(missing) > 0:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeNotEvaluated,
				rationale: "The " + strings.Join(missing, " and ") + " probe profile(s) were not run for this endpoint.",
				reason:    reason("profile_not_run"), refs: obsIDs(all)}}
		case allRejected:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomePass,
				rationale: "Offers pinned to TLS 1.0 and to TLS 1.1 were each refused with a protocol_version alert.",
				refs:      obsIDs(all)}}
		case scannerBlocked:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeNotEvaluated,
				rationale: "The scanner could not offer TLS 1.0 or 1.1 in this run" + statesSuffix(all) + "; the server was not tested.",
				reason:    reason("scanner_could_not_test"), refs: obsIDs(all)}}
		}
		return []result{{subjects: p.subjects(), outcome: evidence.OutcomeIndeterminate,
			rationale: "The TLS 1.0 and 1.1 attempts were not all refused attributably" + statesSuffix(all) + ".",
			reason:    reason("evidence_inconclusive"), refs: obsIDs(all)}}
	})
}

// evalTLS13: pass when any TLS 1.3 handshake was observed; fail only when the
// TLS 1.3-only offer was refused with a protocol-version alert.
func evalTLS13(ev *evaluation) []result {
	return ev.each(func(p *endpoint) []result {
		var tls13 []evidence.Observation
		for _, o := range observed(p.obs) {
			if o.TLS.Negotiated.Version.Code == versionTLS13 {
				tls13 = append(tls13, o)
			}
		}
		if len(tls13) > 0 {
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomePass,
				rationale: "A TLS 1.3 handshake was observed. This is readiness against OMB M-26-15 (TLS 1.3 support by 2030-01-02), not compliance.",
				refs:      obsIDs(tls13)}}
		}
		pinned := withProfile(p.obs, profileTLS13)
		var rejected []evidence.Observation
		allNotAttempted := len(pinned) > 0
		for _, o := range pinned {
			if o.State == evidence.StateRejected && o.Reason != nil && o.Reason.Code == "tls_alert" {
				rejected = append(rejected, o)
			}
			allNotAttempted = allNotAttempted && o.State == evidence.StateNotAttempted
		}
		switch {
		case len(pinned) == 0:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeNotEvaluated,
				rationale: "The tls13 probe profile was not run and no TLS 1.3 handshake was observed.",
				reason:    reason("profile_not_run"), refs: obsIDs(p.obs)}}
		case len(rejected) > 0:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeFail,
				rationale: "An offer pinned to TLS 1.3 was refused with a protocol_version alert, and no TLS 1.3 handshake was observed.",
				refs:      obsIDs(rejected)}}
		case allNotAttempted:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeNotEvaluated,
				rationale: "The TLS 1.3 attempt was not made" + statesSuffix(pinned) + ".",
				reason:    reason("not_attempted"), refs: obsIDs(pinned)}}
		}
		return []result{{subjects: p.subjects(), outcome: evidence.OutcomeIndeterminate,
			rationale: "The TLS 1.3 attempt did not complete and was not attributably refused" + statesSuffix(pinned) + ".",
			reason:    reason("evidence_inconclusive"), refs: obsIDs(pinned)}}
	})
}

// kexClass classifies the key establishment of one negotiated handshake.
type kexClass int

const (
	kexUnknown kexClass = iota
	kexClassical
	kexPQ // hybrid or pure ML-KEM
)

// classifyKex returns the class, a label and the algorithm ID (empty when the
// handshake had no group).
func classifyKex(n *evidence.TLSNegotiated) (kexClass, string, string) {
	if n.Group == nil {
		// No (EC)DHE or KEM group: RSA key transport is the only other TLS 1.2
		// key establishment the client offers.
		if strings.HasPrefix(n.CipherSuite.Name, "TLS_RSA_WITH_") {
			return kexClassical, "RSA key transport (" + n.CipherSuite.Name + ")", ""
		}
		return kexUnknown, fmt.Sprintf("no group recorded, cipher suite 0x%04x", n.CipherSuite.Code), ""
	}
	id, known := evidence.GroupAlgorithmID(n.Group.Code)
	a, ok := evidence.KnownAlgorithm(id)
	if !known || !ok {
		return kexUnknown, fmt.Sprintf("unrecognized group 0x%04x", n.Group.Code), id
	}
	switch a.Family {
	case "hybrid", "ML-KEM":
		return kexPQ, a.Name, id
	case "ECDH":
		return kexClassical, a.Name, id
	}
	return kexUnknown, a.Name, id
}

// evalPQCKex: pass when a hybrid or ML-KEM group was negotiated in any
// observed handshake; a classical negotiation is reported as classical.
func evalPQCKex(ev *evaluation) []result {
	return ev.each(func(p *endpoint) []result {
		obs := observed(p.obs)
		if len(obs) == 0 {
			return []result{noHandshake(p)}
		}
		byClass := map[kexClass][]evidence.Observation{}
		labels := map[kexClass][]string{}
		var algs []string
		for _, o := range obs {
			c, label, id := classifyKex(o.TLS.Negotiated)
			byClass[c] = append(byClass[c], o)
			labels[c] = append(labels[c], fmt.Sprintf("%s in profile %s", label, o.Profile))
			algs = append(algs, ev.algRef(id)...)
		}
		list := func(c kexClass) string {
			return strings.Join(slices.Compact(slices.Sorted(slices.Values(labels[c]))), "; ")
		}
		switch {
		case len(byClass[kexPQ]) > 0:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomePass,
				rationale: "Post-quantum key establishment was negotiated: " + list(kexPQ) + ".",
				refs:      append(obsIDs(byClass[kexPQ]), algs...)}}
		case len(byClass[kexUnknown]) > 0:
			return []result{{subjects: p.subjects(), outcome: evidence.OutcomeIndeterminate,
				rationale: "Key establishment could not be classified: " + list(kexUnknown) + ".",
				reason:    reason("algorithm_unknown"), refs: append(obsIDs(obs), algs...)}}
		}
		return []result{{subjects: p.subjects(), outcome: evidence.OutcomeFail,
			rationale: "Only classical key establishment was observed: " + list(kexClassical) + ". " +
				"This does not show that the server lacks hybrid support: the scanner's offer follows Go crypto/tls defaults for each profile.",
			refs: append(obsIDs(obs), algs...)}}
	})
}
