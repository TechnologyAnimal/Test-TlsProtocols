package evidence

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion is the version of the contract this package writes.
const SchemaVersion = "1.0.0"

const (
	supportedMajor = 1
	supportedMinor = 0
)

// DefaultMaxDocumentBytes bounds documents read by Decode* when no smaller
// limit is given.
const DefaultMaxDocumentBytes = 64 << 20

// Errors returned by decoding.
var (
	ErrUnsupportedVersion = errors.New("evidence: unsupported schema version")
	ErrWrongKind          = errors.New("evidence: wrong document kind")
	ErrTooLarge           = errors.New("evidence: document exceeds size limit")
)

// version is a parsed MAJOR.MINOR.PATCH.
type version struct{ major, minor, patch int }

func parseVersion(s string) (version, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return version{}, fmt.Errorf("%w: %q", ErrUnsupportedVersion, s)
	}
	var v [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || (len(p) > 1 && p[0] == '0') {
			return version{}, fmt.Errorf("%w: %q", ErrUnsupportedVersion, s)
		}
		v[i] = n
	}
	return version{v[0], v[1], v[2]}, nil
}

// newerMinor reports whether a document declares a minor version newer than
// this package supports (so unknown enum values are expected).
func newerMinor(s string) bool {
	v, err := parseVersion(s)
	return err == nil && v.major == supportedMajor && v.minor > supportedMinor
}

func utc(t time.Time) time.Time { return t.UTC() }

func sortedSet(s []string) []string {
	if s == nil {
		return nil
	}
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}

// Canonicalize returns a copy of e in canonical form: set-like collections
// sorted and deduplicated, timestamps in UTC. Order-significant lists are left
// unchanged. Canonicalize does not validate.
func Canonicalize(e *Evidence) *Evidence {
	c := *e
	c.Run.StartedAt, c.Run.CompletedAt = utc(e.Run.StartedAt), utc(e.Run.CompletedAt)
	c.Run.Capabilities = slices.SortedFunc(slices.Values(e.Run.Capabilities), func(a, b Capability) int { return cmp.Compare(a.ID, b.ID) })
	c.Run.Limitations = slices.SortedFunc(slices.Values(e.Run.Limitations), func(a, b Limitation) int { return cmp.Compare(a.Code, b.Code) })
	c.Run.Truncations = slices.SortedFunc(slices.Values(e.Run.Truncations), func(a, b Truncation) int { return cmp.Compare(a.Code, b.Code) })
	if c.Run.Capabilities == nil {
		c.Run.Capabilities = []Capability{}
	}
	if c.Run.Limitations == nil {
		c.Run.Limitations = []Limitation{}
	}

	c.Targets = sortByID(e.Targets, func(t Target) string { return t.ID }, func(t Target) Target {
		t.Inputs = sortedSet(t.Inputs)
		return t
	})
	c.Endpoints = sortByID(e.Endpoints, func(x Endpoint) string { return x.ID }, nil)
	c.Observations = sortByID(e.Observations, func(o Observation) string { return o.ID }, func(o Observation) Observation {
		o.StartedAt, o.CompletedAt = utc(o.StartedAt), utc(o.CompletedAt)
		o.Limitations = sortedSet(o.Limitations)
		if o.DNS != nil {
			d := *o.DNS
			d.Addresses = sortedSet(d.Addresses)
			o.DNS = &d
		}
		return o
	})
	c.Certificates = sortByID(e.Certificates, func(x Certificate) string { return x.ID }, func(x Certificate) Certificate {
		x.NotBefore, x.NotAfter = utc(x.NotBefore), utc(x.NotAfter)
		return x
	})
	c.Keys = sortByID(e.Keys, func(x PublicKey) string { return x.ID }, nil)
	c.Algorithms = sortByID(e.Algorithms, func(x Algorithm) string { return x.ID }, nil)
	c.TrustProfiles = sortByID(e.TrustProfiles, func(x TrustProfile) string { return x.ID }, func(x TrustProfile) TrustProfile {
		if x.Source.RetrievedAt != nil {
			t := x.Source.RetrievedAt.UTC()
			x.Source.RetrievedAt = &t
		}
		return x
	})
	c.TrustPaths = sortByID(e.TrustPaths, func(x TrustPath) string { return x.ID }, func(x TrustPath) TrustPath {
		x.ValidationTime = utc(x.ValidationTime)
		x.Limitations = sortedSet(x.Limitations)
		x.Checks = slices.SortedFunc(slices.Values(x.Checks), func(a, b PathCheck) int { return cmp.Compare(a.Name, b.Name) })
		return x
	})
	c.Relationships = slices.SortedFunc(slices.Values(e.Relationships), compareRel)
	c.Relationships = slices.Compact(c.Relationships)
	if c.Relationships == nil {
		c.Relationships = []Relationship{}
	}
	return &c
}

func compareRel(a, b Relationship) int {
	return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
}

// sortByID copies s, applies norm to each element, and sorts by id. It never
// returns nil, so required arrays serialize as [].
func sortByID[T any](s []T, id func(T) string, norm func(T) T) []T {
	out := make([]T, 0, len(s))
	for _, v := range s {
		if norm != nil {
			v = norm(v)
		}
		out = append(out, v)
	}
	slices.SortStableFunc(out, func(a, b T) int { return cmp.Compare(id(a), id(b)) })
	return out
}

// CanonicalizeAssessment returns a copy of a in canonical form.
func CanonicalizeAssessment(a *Assessment) *Assessment {
	c := *a
	c.EvaluatedAt = utc(a.EvaluatedAt)
	c.Results = sortByID(a.Results, func(r Result) string { return r.ID }, func(r Result) Result {
		r.Subjects = sortedSet(r.Subjects)
		r.EvidenceRefs = sortedSet(r.EvidenceRefs)
		return r
	})
	c.Findings = sortByID(a.Findings, func(f Finding) string { return f.ID }, func(f Finding) Finding {
		f.Subjects = sortedSet(f.Subjects)
		f.ResultIDs = sortedSet(f.ResultIDs)
		return f
	})
	return &c
}

func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Marshal returns the canonical JSON encoding of e: canonical form, two-space
// indentation, no HTML escaping, trailing newline. Equal evidence always
// produces identical bytes.
func Marshal(e *Evidence) ([]byte, error) { return encode(Canonicalize(e)) }

// MarshalAssessment returns the canonical JSON encoding of a.
func MarshalAssessment(a *Assessment) ([]byte, error) {
	return encode(CanonicalizeAssessment(a))
}

// Digest returns "sha256:" + hex SHA-256 of Marshal(e).
func Digest(e *Evidence) (string, error) {
	b, err := Marshal(e)
	if err != nil {
		return "", err
	}
	return DigestBytes(b), nil
}

// DigestBytes returns "sha256:" + hex SHA-256 of b.
func DigestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type envelope struct {
	SchemaVersion string `json:"schema_version"`
	Kind          Kind   `json:"kind"`
}

// readBounded reads at most limit bytes and fails if more are available.
func readBounded(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = DefaultMaxDocumentBytes
	}
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}

func decode(b []byte, want Kind, v any) error {
	var env envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("evidence: decode: %w", err)
	}
	ver, err := parseVersion(env.SchemaVersion)
	if err != nil {
		return err
	}
	if ver.major != supportedMajor {
		return fmt.Errorf("%w: %s (supported major %d)", ErrUnsupportedVersion, env.SchemaVersion, supportedMajor)
	}
	if env.Kind != want {
		return fmt.Errorf("%w: got %q, want %q", ErrWrongKind, env.Kind, want)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	// Unknown fields are tolerated within a known major version (ADR-012).
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("evidence: decode: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("evidence: decode: trailing data after document")
	}
	return nil
}

// DecodeEvidence reads one evidence document of at most limit bytes (0 means
// DefaultMaxDocumentBytes). It rejects unknown major versions and other kinds.
// It does not validate; call Validate.
func DecodeEvidence(r io.Reader, limit int64) (*Evidence, error) {
	b, err := readBounded(r, limit)
	if err != nil {
		return nil, err
	}
	var e Evidence
	if err := decode(b, KindEvidence, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// DecodeAssessment reads one assessment document; see DecodeEvidence.
func DecodeAssessment(r io.Reader, limit int64) (*Assessment, error) {
	b, err := readBounded(r, limit)
	if err != nil {
		return nil, err
	}
	var a Assessment
	if err := decode(b, KindAssessment, &a); err != nil {
		return nil, err
	}
	return &a, nil
}
