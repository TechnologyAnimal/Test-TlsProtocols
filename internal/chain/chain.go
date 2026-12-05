// Package chain builds trust paths for observed TLS handshakes under named
// trust profiles (ADR-005, docs/specifications/tls-probing.md).
//
// It keeps four things apart: the presented chain (as sent, in the
// observation), constructed trust paths (here, one per path that crypto/x509
// finds, per profile), affected CA keys (a policy fact, PR-5) and predicted
// browser behaviour (never asserted). crypto/x509 is not a browser verifier and
// may not enumerate every path a browser would build. Nothing is fetched: no
// AIA, CT or revocation. A path that cannot reach an anchor from the presented
// certificates is indeterminate, not invalid.
package chain

import (
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Profile is a trust profile and its anchors.
type Profile struct {
	Meta    evidence.TrustProfile // the ID is derived when added to evidence
	Anchors []*x509.Certificate   // deduplicated, ordered by certificate ID
}

// MaxAnchors bounds a trust profile.
const MaxAnchors = 4096

// ParsePEM reads CERTIFICATE blocks. Text between blocks (comments) is
// ignored; any other block type is an error. Duplicates are removed and the
// result is ordered by certificate ID.
func ParsePEM(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	seen := map[string]bool{}
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("chain: unexpected PEM block %q", blk.Type)
		}
		if len(blk.Bytes) > evidence.MaxCertificateDER {
			return nil, fmt.Errorf("chain: certificate of %d bytes exceeds %d", len(blk.Bytes), evidence.MaxCertificateDER)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("chain: certificate %d: %w", len(out)+1, err)
		}
		if id := evidence.CertificateID(c.Raw); !seen[id] {
			seen[id] = true
			out = append(out, c)
		}
		if len(out) > MaxAnchors {
			return nil, fmt.Errorf("chain: more than %d certificates", MaxAnchors)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("chain: no certificates found")
	}
	slices.SortFunc(out, func(a, b *x509.Certificate) int {
		return cmp.Compare(evidence.CertificateID(a.Raw), evidence.CertificateID(b.Raw))
	})
	return out, nil
}

// AnchorDigest identifies an anchor set independently of file order, PEM
// formatting and duplicates: SHA-256 over the sorted, newline-joined certificate
// IDs.
func AnchorDigest(anchors []*x509.Certificate) string {
	ids := make([]string, len(anchors))
	for i, a := range anchors {
		ids[i] = evidence.CertificateID(a.Raw)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// UserProvided makes a profile from an operator-supplied PEM bundle.
func UserProvided(name string, pemData []byte) (*Profile, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("chain: a trust profile needs a name")
	}
	anchors, err := ParsePEM(pemData)
	if err != nil {
		return nil, err
	}
	return &Profile{
		Meta: evidence.TrustProfile{Kind: evidence.TrustUserProvided, Name: name, AnchorCount: len(anchors),
			Source: evidence.TrustSource{Digest: AnchorDigest(anchors)}},
		Anchors: anchors,
	}, nil
}

func (p *Profile) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, a := range p.Anchors {
		pool.AddCert(a)
	}
	return pool
}

var verifier = evidence.Verifier{Name: "crypto/x509", Version: runtime.Version()}

// Limitations recorded on every path.
var pathLimitations = []string{"not_a_browser_verifier", "revocation_not_checked"}

// AddTrustPaths returns a copy of e with the profiles and, for every observed
// TLS handshake with a presented chain, the trust paths under each profile. The
// validation time is the observation's completion time. e is not modified.
func AddTrustPaths(e *evidence.Evidence, profiles []*Profile) (*evidence.Evidence, []evidence.Issue, error) {
	b, err := evidence.BuilderFrom(e)
	if err != nil {
		return nil, nil, err
	}
	der := map[string][]byte{}
	for _, c := range e.Certificates {
		der[c.ID] = c.DER
	}
	type loaded struct {
		p    *Profile
		id   string
		pool *x509.CertPool
	}
	var ps []loaded
	for _, p := range profiles {
		id, err := b.AddTrustProfile(p.Meta)
		if err != nil {
			return nil, nil, err
		}
		ps = append(ps, loaded{p, id, p.pool()})
	}
	for _, o := range e.Observations {
		if o.State != evidence.StateObserved || o.TLS == nil || o.TLS.Negotiated == nil || len(o.TLS.Negotiated.PeerCertificates) == 0 {
			continue
		}
		presented := make([]*x509.Certificate, 0, len(o.TLS.Negotiated.PeerCertificates))
		for _, id := range o.TLS.Negotiated.PeerCertificates {
			c, err := x509.ParseCertificate(der[id])
			if err != nil {
				return nil, nil, fmt.Errorf("chain: observation %s: certificate %s: %w", o.ID, id, err)
			}
			presented = append(presented, c)
		}
		for _, lp := range ps {
			for _, t := range paths(o, presented, lp.pool) {
				t.TrustProfileID = lp.id
				for i, c := range t.certs {
					id, err := b.AddCertificate(c)
					if err != nil {
						return nil, nil, err
					}
					t.Certificates = append(t.Certificates, id)
					if i > 0 && t.signaturesVerified { // issuance is a fact only where x509 verified the signature
						b.Relate(evidence.RelIssuedBy, t.Certificates[i-1], id)
					}
				}
				if _, err := b.AddTrustPath(t.TrustPath); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	return b.Build()
}

// path is a trust path before certificate IDs are assigned.
type path struct {
	evidence.TrustPath
	certs              []*x509.Certificate
	signaturesVerified bool // every adjacent pair in certs was verified by crypto/x509
}

func newPath(o evidence.Observation, certs []*x509.Certificate, status evidence.PathStatus, checks ...evidence.PathCheck) path {
	return path{TrustPath: evidence.TrustPath{ObservationID: o.ID, Verifier: verifier, ValidationTime: o.CompletedAt,
		Status: status, Checks: checks, Limitations: pathLimitations}, certs: certs}
}

// paths builds the trust paths for one observation under one anchor pool.
func paths(o evidence.Observation, presented []*x509.Certificate, roots *x509.CertPool) []path {
	leaf := presented[0]
	inter := x509.NewCertPool()
	for _, c := range presented[1:] {
		inter.AddCert(c)
	}
	host := hostnameCheck(leaf, o.TLS.Requested.ServerName)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: o.CompletedAt,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return []path{failedPath(o, leaf, err, host)}
	}
	status := evidence.PathValid
	if host.Result == evidence.CheckFailed {
		status = evidence.PathInvalid
	}
	var out []path
	seen := map[string]bool{}
	for _, ch := range chains {
		key := chainKey(ch)
		if seen[key] {
			continue
		}
		seen[key] = true
		p := newPath(o, ch, status,
			evidence.PathCheck{Name: "signature", Result: evidence.CheckPassed},
			evidence.PathCheck{Name: "validity", Result: evidence.CheckPassed},
			evidence.PathCheck{Name: "constraints", Result: evidence.CheckPassed, Detail: "X.509 basic, name and extended-key-usage constraints as checked by crypto/x509; upstream root-program constraints are not evaluated"},
			host)
		p.signaturesVerified = true
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b path) int { return cmp.Compare(chainKey(a.certs), chainKey(b.certs)) })
	return out
}

func chainKey(ch []*x509.Certificate) string {
	ids := make([]string, len(ch))
	for i, c := range ch {
		ids[i] = evidence.CertificateID(c.Raw)
	}
	return strings.Join(ids, ",")
}

func hostnameCheck(leaf *x509.Certificate, serverName string) evidence.PathCheck {
	if serverName == "" {
		return evidence.PathCheck{Name: "hostname", Result: evidence.CheckNotChecked, Detail: "no server name was requested"}
	}
	if err := leaf.VerifyHostname(serverName); err != nil {
		return evidence.PathCheck{Name: "hostname", Result: evidence.CheckFailed, Detail: fmt.Sprintf("the leaf is not valid for %q", serverName)}
	}
	return evidence.PathCheck{Name: "hostname", Result: evidence.CheckPassed}
}

// failedPath records a verification that returned no chain. Only the leaf is
// known to be on the path.
func failedPath(o evidence.Observation, leaf *x509.Certificate, err error, host evidence.PathCheck) path {
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var ia x509.InsecureAlgorithmError
	p := func(status evidence.PathStatus, c evidence.PathCheck) path {
		t := newPath(o, []*x509.Certificate{leaf}, status, c, host)
		t.Limitations = append(slices.Clone(pathLimitations), "path_not_constructed")
		return t
	}
	switch {
	case errors.As(err, &ua):
		return p(evidence.PathIndeterminate, evidence.PathCheck{Name: "anchor", Result: evidence.CheckFailed,
			Detail: "no path from the presented certificates to an anchor of this profile; intermediates are not fetched"})
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return p(evidence.PathInvalid, evidence.PathCheck{Name: "validity", Result: evidence.CheckFailed, Detail: ci.Error()})
	case errors.As(err, &ci):
		return p(evidence.PathInvalid, evidence.PathCheck{Name: "constraints", Result: evidence.CheckFailed, Detail: ci.Error()})
	case errors.As(err, &ia):
		return p(evidence.PathInvalid, evidence.PathCheck{Name: "signature", Result: evidence.CheckFailed, Detail: ia.Error()})
	}
	return p(evidence.PathIndeterminate, evidence.PathCheck{Name: "verification", Result: evidence.CheckNotChecked, Detail: err.Error()})
}
