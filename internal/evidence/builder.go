package evidence

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// ErrConflict reports two different entities with the same identity.
var ErrConflict = errors.New("evidence: conflicting duplicate")

// Builder assembles an evidence document. Adding an entity that already
// exists with identical content is a no-op; adding different content under the
// same identity is an ErrConflict. Build canonicalizes and validates.
// A Builder is not safe for concurrent use.
type Builder struct {
	e   Evidence
	idx map[string]int // entity id → index in its collection
	rel map[Relationship]bool
}

// NewBuilder starts a document for run. Run.Capabilities and Run.Limitations
// may be filled now or later through Run().
func NewBuilder(run Run) *Builder {
	return &Builder{
		e:   Evidence{SchemaVersion: SchemaVersion, Kind: KindEvidence, Run: run},
		idx: map[string]int{},
		rel: map[Relationship]bool{},
	}
}

// Run gives access to the run record, e.g. to set CompletedAt.
func (b *Builder) Run() *Run { return &b.e.Run }

func sameJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

func add[T any](b *Builder, list *[]T, id string, v T) (string, error) {
	if i, ok := b.idx[id]; ok {
		if !sameJSON((*list)[i], v) {
			return id, fmt.Errorf("%w: %s", ErrConflict, id)
		}
		return id, nil
	}
	b.idx[id] = len(*list)
	*list = append(*list, v)
	return id, nil
}

// NormalizeTargetName normalizes an operator-supplied name: IP literals take
// their canonical form; DNS names are lowercased without a trailing dot.
func NormalizeTargetName(input string) (TargetKind, string, error) {
	s := strings.TrimSpace(input)
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", "", fmt.Errorf("evidence: scoped address %q is not a supported target", input)
		}
		return TargetIPAddress, a.Unmap().String(), nil
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) > maxNameLen || !reDNSName.MatchString(s) {
		return "", "", fmt.Errorf("evidence: %q is not a valid DNS name", input)
	}
	return TargetDNSName, s, nil
}

// AddTarget records a target from an operator input. Inputs that normalize to
// the same name are merged.
func (b *Builder) AddTarget(input string, labels map[string]string) (string, error) {
	kind, name, err := NormalizeTargetName(input)
	if err != nil {
		return "", err
	}
	id := TargetID(kind, name)
	if i, ok := b.idx[id]; ok {
		t := &b.e.Targets[i]
		if !sameJSON(t.Labels, labels) {
			return id, fmt.Errorf("%w: %s labels", ErrConflict, id)
		}
		if !slices.Contains(t.Inputs, input) {
			t.Inputs = append(t.Inputs, input)
		}
		return id, nil
	}
	return add(b, &b.e.Targets, id, Target{ID: id, Kind: kind, Name: name, Inputs: []string{input}, Labels: labels})
}

// AddEndpoint records a TCP endpoint.
func (b *Builder) AddEndpoint(addr netip.Addr, port int) (string, error) {
	a := addr.Unmap().WithZone("").String()
	id := EndpointID(TransportTCP, a, port)
	return add(b, &b.e.Endpoints, id, Endpoint{ID: id, Transport: TransportTCP, Address: a, Port: port})
}

// AddObservation records one attempt. The ID is derived; a caller-supplied ID
// is overwritten.
func (b *Builder) AddObservation(o Observation) (string, error) {
	o.ID = ObservationID(b.e.Run.ID, o.TargetID, o.EndpointID, o.Protocol, o.Profile, o.Sequence)
	return add(b, &b.e.Observations, o.ID, o)
}

// AddCertificate records a certificate with its key and algorithms and
// returns the certificate ID.
func (b *Builder) AddCertificate(c *x509.Certificate) (string, error) {
	cert, key, algs := CertificateAssets(c)
	for _, a := range algs {
		if _, err := add(b, &b.e.Algorithms, a.ID, a); err != nil {
			return "", err
		}
	}
	if _, err := add(b, &b.e.Keys, key.ID, key); err != nil {
		return "", err
	}
	return add(b, &b.e.Certificates, cert.ID, cert)
}

// AddAlgorithms records vocabulary algorithms and their components. An ID
// outside the vocabulary is an error; record such algorithms explicitly with
// AddAlgorithm.
func (b *Builder) AddAlgorithms(ids ...string) error {
	for _, id := range ids {
		if _, ok := KnownAlgorithm(id); !ok {
			return fmt.Errorf("evidence: %q is not in the algorithm vocabulary", id)
		}
	}
	for _, a := range AlgorithmClosure(ids...) {
		if _, err := add(b, &b.e.Algorithms, a.ID, a); err != nil {
			return err
		}
	}
	return nil
}

// AddAlgorithm records an algorithm outside the vocabulary (for example an
// unknown IANA group).
func (b *Builder) AddAlgorithm(a Algorithm) (string, error) {
	return add(b, &b.e.Algorithms, a.ID, a)
}

// AddTrustProfile records a trust profile; the ID is derived.
func (b *Builder) AddTrustProfile(t TrustProfile) (string, error) {
	t.ID = TrustProfileID(t.Kind, t.Name, t.Source.Digest)
	return add(b, &b.e.TrustProfiles, t.ID, t)
}

// AddTrustPath records a constructed path; the ID is derived.
func (b *Builder) AddTrustPath(t TrustPath) (string, error) {
	t.ID = TrustPathID(t.ObservationID, t.TrustProfileID, t.Verifier, t.Certificates)
	return add(b, &b.e.TrustPaths, t.ID, t)
}

// Relate records a relationship once.
func (b *Builder) Relate(typ RelationshipType, from, to string) {
	r := Relationship{Type: typ, From: from, To: to}
	if !b.rel[r] {
		b.rel[r] = true
		b.e.Relationships = append(b.e.Relationships, r)
	}
}

// Build returns the canonical, validated document. Warnings are returned with
// a nil error; any error-level issue fails the build.
func (b *Builder) Build() (*Evidence, []Issue, error) {
	e := Canonicalize(&b.e)
	issues := Validate(e)
	return e, issues, Err(issues)
}

// BuilderFrom starts a builder holding a deep copy of e, so a later stage (for
// example trust path construction) can add entities without mutating e.
func BuilderFrom(e *Evidence) (*Builder, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	var c Evidence
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	b := &Builder{e: c, idx: map[string]int{}, rel: map[Relationship]bool{}}
	index := func(i int, id string) { b.idx[id] = i }
	for i, v := range c.Targets {
		index(i, v.ID)
	}
	for i, v := range c.Endpoints {
		index(i, v.ID)
	}
	for i, v := range c.Observations {
		index(i, v.ID)
	}
	for i, v := range c.Certificates {
		index(i, v.ID)
	}
	for i, v := range c.Keys {
		index(i, v.ID)
	}
	for i, v := range c.Algorithms {
		index(i, v.ID)
	}
	for i, v := range c.TrustProfiles {
		index(i, v.ID)
	}
	for i, v := range c.TrustPaths {
		index(i, v.ID)
	}
	for _, r := range c.Relationships {
		b.rel[r] = true
	}
	return b, nil
}
