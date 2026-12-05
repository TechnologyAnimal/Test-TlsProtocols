package evidence

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strconv"
)

// Identity derivation.
//
// Derived IDs are "<prefix>" + the first 128 bits (32 lowercase hex digits)
// of SHA-256 over a domain-separated, length-delimited tuple:
//
//	"ttp-evidence-id/v1" 0x00 domain 0x00 { uvarint(len(c)) c }...
//
// Length prefixes make the encoding injective: ("ab","c") and ("a","bc")
// differ. The domain separates entity kinds that share component values.
// Content-addressed assets use the full 256-bit digest instead.

// idTag is frozen (ADR-012, 2026-12-04): an opaque constant that does not follow
// the product name. Changing it changes every ID and requires a new major version.
const idTag = "ttp-evidence-id/v1"

// ID prefixes.
const (
	PrefixRun          = "run:"
	PrefixTarget       = "tgt:"
	PrefixEndpoint     = "ep:"
	PrefixObservation  = "obs:"
	PrefixCertificate  = "cert:sha256:"
	PrefixKey          = "key:sha256:"
	PrefixAlgorithm    = "alg:"
	PrefixTrustProfile = "tp:"
	PrefixTrustPath    = "path:"
	PrefixResult       = "res:"
	PrefixFinding      = "fnd:"
)

func derive(prefix, domain string, components ...string) string {
	h := sha256.New()
	h.Write([]byte(idTag))
	h.Write([]byte{0})
	h.Write([]byte(domain))
	h.Write([]byte{0})
	var n [binary.MaxVarintLen64]byte
	for _, c := range components {
		h.Write(n[:binary.PutUvarint(n[:], uint64(len(c)))])
		h.Write([]byte(c))
	}
	sum := h.Sum(nil)
	return prefix + hex.EncodeToString(sum[:16])
}

// NewRunID returns a random run ID read from r (use crypto/rand.Reader).
func NewRunID(r io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", fmt.Errorf("evidence: run id: %w", err)
	}
	return PrefixRun + hex.EncodeToString(b[:]), nil
}

// TargetID identifies a target by its kind and normalized name.
func TargetID(kind TargetKind, name string) string {
	return derive(PrefixTarget, "target", string(kind), name)
}

// EndpointID identifies a network endpoint.
func EndpointID(transport Transport, address string, port int) string {
	return derive(PrefixEndpoint, "endpoint", string(transport), address, strconv.Itoa(port))
}

// ObservationID identifies one attempt within one run. endpointID may be empty.
func ObservationID(runID, targetID, endpointID string, protocol Protocol, profile string, sequence int) string {
	return derive(PrefixObservation, "observation", runID, targetID, endpointID, string(protocol), profile, strconv.Itoa(sequence))
}

// CertificateID content-addresses a certificate by its full DER encoding.
func CertificateID(der []byte) string {
	sum := sha256.Sum256(der)
	return PrefixCertificate + hex.EncodeToString(sum[:])
}

// KeyID content-addresses a public key by its DER SubjectPublicKeyInfo.
func KeyID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return PrefixKey + hex.EncodeToString(sum[:])
}

// TrustProfileID identifies a trust profile by kind, name and input digest, so
// a changed dataset yields a new identity.
func TrustProfileID(kind TrustProfileKind, name, sourceDigest string) string {
	return derive(PrefixTrustProfile, "trust_profile", string(kind), name, sourceDigest)
}

// TrustPathID identifies one constructed path for one observation.
func TrustPathID(observationID, trustProfileID string, v Verifier, certificates []string) string {
	c := append([]string{observationID, trustProfileID, v.Name, v.Version}, certificates...)
	return derive(PrefixTrustPath, "trust_path", c...)
}

// ResultID identifies a rule outcome for a scope. Subjects are treated as a
// set (sorted before hashing).
func ResultID(ruleID, ruleVersion string, subjects []string) string {
	s := slices.Sorted(slices.Values(subjects))
	return derive(PrefixResult, "result", append([]string{ruleID, ruleVersion}, s...)...)
}

// FindingID identifies a finding independently of run and rule version, so
// findings can be tracked across runs and policy updates.
func FindingID(ruleID string, subjects []string) string {
	s := slices.Sorted(slices.Values(subjects))
	return derive(PrefixFinding, "finding", append([]string{ruleID}, s...)...)
}
