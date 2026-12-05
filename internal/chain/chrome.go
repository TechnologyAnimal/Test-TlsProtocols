package chain

import (
	"bytes"
	"cmp"
	"crypto/x509"
	_ "embed" // the Chrome Root Store reference dataset
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// The Chrome Root Store reference dataset (ADR-005), embedded by
// tools/chrome-root-store/update.sh from a pinned Chromium commit, with
// provenance. Nothing is downloaded at run time. It is a reference dataset, not
// Chrome's verifier: paths are built by crypto/x509, and the upstream
// constraints are recorded as metadata without being evaluated.
//
// Chrome's TLS anchors are every trust_anchors entry plus the additional_certs
// entries marked tls_trust_anchor (trusted intermediates, for intermediate
// elision). The other additional_certs (EUTL/QWAC) are not TLS anchors.

var (
	//go:embed data/chrome-root-store/root_store.textproto
	crsTextproto []byte
	//go:embed data/chrome-root-store/root_store.pem
	crsRootPEM []byte
	//go:embed data/chrome-root-store/additional.pem
	crsAdditionalPEM []byte
	//go:embed data/chrome-root-store/provenance.json
	crsProvenanceJSON []byte
)

// ChromeRootStoreName is the trust profile name of the embedded dataset.
const ChromeRootStoreName = "Chrome Root Store"

// Limitations recorded on the Chrome Root Store profile.
var crsLimitations = []string{
	"not_a_browser_verifier",
	"upstream_constraints_not_evaluated",
	"anchor_expiry_and_constraints_always_enforced",
}

// ChromeRootStore returns the embedded Chrome Root Store as a trust profile.
// Each call returns a fresh copy; the dataset is parsed once.
func ChromeRootStore() (*Profile, error) {
	p, err := loadChromeRootStoreOnce()
	if err != nil {
		return nil, err
	}
	cp := *p
	cp.Anchors = slices.Clone(p.Anchors)
	cp.Meta.Constraints = slices.Clone(p.Meta.Constraints)
	cp.Meta.Limitations = slices.Clone(p.Meta.Limitations)
	if p.Meta.Source.RetrievedAt != nil {
		at := *p.Meta.Source.RetrievedAt
		cp.Meta.Source.RetrievedAt = &at
	}
	return &cp, nil
}

var loadChromeRootStoreOnce = sync.OnceValues(func() (*Profile, error) {
	return loadChromeRootStore(crsTextproto, crsRootPEM, crsAdditionalPEM, crsProvenanceJSON)
})

type crsProvenance struct {
	Source       string            `json:"source"`
	URL          string            `json:"url"`
	Commit       string            `json:"commit"`
	RetrievedAt  string            `json:"retrieved_at"`
	VersionMajor int64             `json:"version_major"`
	License      string            `json:"license"`
	Upstream     map[string]string `json:"upstream_sha256"`
	Embedded     map[string]string `json:"embedded_sha256"`
}

// crsEntry is one trust_anchors or additional_certs entry.
type crsEntry struct {
	sha256      string
	additional  bool
	tlsAnchor   bool
	constraints []string // one rendered ConstraintSet each; Chrome requires any one
	flags       []string // enforce_anchor_expiry, enforce_anchor_constraints
}

func loadChromeRootStore(textproto, rootPEM, additionalPEM, provJSON []byte) (*Profile, error) {
	var prov crsProvenance
	dec := json.NewDecoder(bytes.NewReader(provJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&prov); err != nil {
		return nil, fmt.Errorf("chain: chrome root store provenance: %w", err)
	}
	retrieved, err := time.Parse(time.DateOnly, prov.RetrievedAt)
	if err != nil {
		return nil, fmt.Errorf("chain: chrome root store provenance: %w", err)
	}
	if prov.URL == "" || prov.Commit == "" || prov.License == "" {
		return nil, errors.New("chain: chrome root store provenance is incomplete")
	}
	fields, err := parseTextproto(textproto)
	if err != nil {
		return nil, err
	}
	version, entries, err := crsEntries(fields)
	if err != nil {
		return nil, err
	}
	if version != prov.VersionMajor {
		return nil, fmt.Errorf("chain: textproto version %d, provenance says %d", version, prov.VersionMajor)
	}
	roots, err := certsBySHA256(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("chain: root_store.pem: %w", err)
	}
	additional, err := certsBySHA256(additionalPEM)
	if err != nil {
		return nil, fmt.Errorf("chain: additional.pem: %w", err)
	}
	var anchors []*x509.Certificate
	var constraints []string
	for _, e := range entries {
		pool, file := roots, "root_store.pem"
		if e.additional {
			pool, file = additional, "additional.pem"
		}
		c, ok := pool[e.sha256]
		if !ok {
			return nil, fmt.Errorf("chain: textproto references %s, which is not in %s", e.sha256, file)
		}
		if !e.tlsAnchor {
			continue
		}
		anchors = append(anchors, c)
		id := evidence.CertificateID(c.Raw)
		if len(e.constraints) > 0 {
			constraints = append(constraints, id+" trusted if one of: "+strings.Join(e.constraints, " | "))
		}
		if len(e.flags) > 0 {
			constraints = append(constraints, id+" "+strings.Join(e.flags, ", "))
		}
	}
	if len(anchors) == 0 || len(anchors) > MaxAnchors {
		return nil, fmt.Errorf("chain: chrome root store has %d TLS anchors", len(anchors))
	}
	slices.SortFunc(anchors, func(a, b *x509.Certificate) int {
		return cmp.Compare(evidence.CertificateID(a.Raw), evidence.CertificateID(b.Raw))
	})
	if len(slices.CompactFunc(slices.Clone(anchors), func(a, b *x509.Certificate) bool { return a.Equal(b) })) != len(anchors) {
		return nil, errors.New("chain: chrome root store lists an anchor twice")
	}
	slices.Sort(constraints)
	return &Profile{
		Meta: evidence.TrustProfile{
			Kind:    evidence.TrustReferenceDataset,
			Name:    ChromeRootStoreName,
			Version: strconv.FormatInt(version, 10),
			Source: evidence.TrustSource{URL: prov.URL, Commit: prov.Commit, RetrievedAt: &retrieved,
				Digest: AnchorDigest(anchors), License: prov.License},
			AnchorCount: len(anchors),
			Constraints: constraints,
			Limitations: slices.Clone(crsLimitations),
		},
		Anchors: anchors,
	}, nil
}

// certsBySHA256 indexes the certificates of a PEM bundle by the hex SHA-256 of
// their DER, which is how the textproto references them.
func certsBySHA256(data []byte) (map[string]*x509.Certificate, error) {
	certs, err := ParsePEM(data)
	if err != nil {
		return nil, err
	}
	m := make(map[string]*x509.Certificate, len(certs))
	for _, c := range certs {
		m[strings.TrimPrefix(evidence.CertificateID(c.Raw), evidence.PrefixCertificate)] = c
	}
	return m, nil
}

var reSHA256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// crsEntries interprets the RootStore message. Unknown fields are errors, so a
// schema change upstream is noticed when the dataset is updated.
func crsEntries(fields []tpField) (int64, []crsEntry, error) {
	var version int64 = -1
	var entries []crsEntry
	for _, f := range fields {
		switch f.name {
		case "version_major":
			if f.msg != nil || version >= 0 {
				return 0, nil, fmt.Errorf("chain: textproto line %d: bad or repeated version_major", f.line)
			}
			v, err := strconv.ParseInt(f.scalar, 10, 64)
			if err != nil || v < 0 {
				return 0, nil, fmt.Errorf("chain: textproto line %d: version_major %q", f.line, f.scalar)
			}
			version = v
		case "trust_anchors", "additional_certs":
			if f.msg == nil {
				return 0, nil, fmt.Errorf("chain: textproto line %d: %s is not a message", f.line, f.name)
			}
			e, err := crsAnchor(f)
			if err != nil {
				return 0, nil, err
			}
			entries = append(entries, e)
		default:
			return 0, nil, fmt.Errorf("chain: textproto line %d: unknown field %s", f.line, f.name)
		}
	}
	if version < 0 {
		return 0, nil, errors.New("chain: textproto has no version_major")
	}
	return version, entries, nil
}

func crsAnchor(m tpField) (crsEntry, error) {
	e := crsEntry{additional: m.name == "additional_certs", tlsAnchor: m.name == "trust_anchors"}
	bad := func(f tpField, why string) (crsEntry, error) {
		return crsEntry{}, fmt.Errorf("chain: textproto line %d: %s %s", f.line, f.name, why)
	}
	for _, f := range m.msg {
		if f.name == "constraints" {
			if f.msg == nil {
				return bad(f, "is not a message")
			}
			c, err := crsConstraintSet(f)
			if err != nil {
				return crsEntry{}, err
			}
			e.constraints = append(e.constraints, c)
			continue
		}
		if f.msg != nil {
			return bad(f, "is not a scalar")
		}
		var flag bool
		switch f.name {
		case "sha256_hex":
			if e.sha256 != "" || !reSHA256Hex.MatchString(f.scalar) {
				return bad(f, "is repeated or not lowercase hex SHA-256")
			}
			e.sha256 = f.scalar
		case "crs_root_id":
			if _, err := strconv.ParseInt(f.scalar, 10, 32); err != nil {
				return bad(f, "is not an int32")
			}
		case "ev_policy_oids", "display_name", "trust_anchor_id":
			// Recorded upstream; not used for TLS path building.
		case "eutl", "tls_trust_anchor", "enforce_anchor_expiry", "enforce_anchor_constraints":
			switch f.scalar {
			case "true":
				flag = true
			case "false":
			default:
				return bad(f, "is not a bool")
			}
			switch f.name {
			case "tls_trust_anchor":
				e.tlsAnchor = e.tlsAnchor || flag
			case "enforce_anchor_expiry", "enforce_anchor_constraints":
				if flag {
					e.flags = append(e.flags, f.name)
				}
			}
		case "der":
			return bad(f, "inline DER is not supported; certificates are referenced by sha256_hex")
		default:
			return bad(f, "is an unknown field")
		}
	}
	if e.sha256 == "" {
		return crsEntry{}, fmt.Errorf("chain: textproto line %d: %s has no sha256_hex", m.line, m.name)
	}
	slices.Sort(e.flags)
	return e, nil
}

// crsConstraintSet renders a ConstraintSet as metadata, in upstream field
// order. Fields ending in _sec are Unix seconds and are shown as UTC times.
func crsConstraintSet(m tpField) (string, error) {
	parts := make([]string, 0, len(m.msg))
	for _, f := range m.msg {
		if f.msg != nil {
			return "", fmt.Errorf("chain: textproto line %d: constraint %s is not a scalar", f.line, f.name)
		}
		v := f.scalar
		if strings.HasSuffix(f.name, "_sec") {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return "", fmt.Errorf("chain: textproto line %d: %s %q", f.line, f.name, v)
			}
			v = time.Unix(n, 0).UTC().Format(time.RFC3339)
		}
		parts = append(parts, f.name+"="+strconv.Quote(v))
	}
	return "{" + strings.Join(parts, ", ") + "}", nil
}
