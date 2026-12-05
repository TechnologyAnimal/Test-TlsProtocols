package evidence

import "time"

// Evidence is an immutable record of one scan run. Fields without omitempty are
// required. Set-like slices are sorted by Canonicalize. Order-significant
// slices are documented as such.
type Evidence struct {
	SchemaVersion string `json:"schema_version"`
	Kind          Kind   `json:"kind"`
	Run           Run    `json:"run"`

	Targets      []Target      `json:"targets"`
	Endpoints    []Endpoint    `json:"endpoints"`
	Observations []Observation `json:"observations"`

	Certificates []Certificate `json:"certificates"`
	Keys         []PublicKey   `json:"keys"`
	Algorithms   []Algorithm   `json:"algorithms"`

	TrustProfiles []TrustProfile `json:"trust_profiles"`
	TrustPaths    []TrustPath    `json:"trust_paths"`

	Relationships []Relationship `json:"relationships"`
}

// Run describes the scan as a whole: who ran it, how, and how complete it is.
type Run struct {
	ID           string       `json:"id"` // "run:" + 32 hex; random per run (NewRunID)
	StartedAt    time.Time    `json:"started_at"`
	CompletedAt  time.Time    `json:"completed_at"`
	Scanner      Scanner      `json:"scanner"`
	ConfigDigest string       `json:"config_digest,omitempty"` // "sha256:" + 64 hex of the effective configuration
	Capabilities []Capability `json:"capabilities"`
	Limitations  []Limitation `json:"limitations"`
	Completeness Completeness `json:"completeness"`
	Truncations  []Truncation `json:"truncations,omitempty"`
}

// Scanner identifies the build that produced the evidence.
type Scanner struct {
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	Commit     string     `json:"commit,omitempty"`
	GoVersion  string     `json:"go_version"`
	OS         string     `json:"os"`
	Arch       string     `json:"arch"`
	CryptoMode CryptoMode `json:"crypto_mode"`
}

// CryptoMode records the scanner's own cryptographic operating mode. It makes
// no claim about CMVP validation of the module in use, and none about the
// remote endpoint.
type CryptoMode struct {
	FIPS140       FIPS140Mode `json:"fips140"`
	ModuleVersion string      `json:"module_version,omitempty"` // as reported by the runtime, e.g. "v1.0.0"
}

// Capability records whether a scanner feature could be exercised in this run.
// IDs are dotted lowercase names such as "tls.group.x25519mlkem768".
type Capability struct {
	ID     string           `json:"id"`
	Status CapabilityStatus `json:"status"`
	Detail string           `json:"detail,omitempty"`
}

// Limitation records something the scanner cannot observe, so consumers do not
// mistake absence for a negative. Example: "tls.peer_signature_scheme_unobservable".
type Limitation struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Truncation records work the run deliberately did not do.
type Truncation struct {
	Code    string `json:"code"`
	Detail  string `json:"detail"`
	Omitted int    `json:"omitted"`
}

// Target is what the operator asked to assess, as named.
type Target struct {
	ID     string            `json:"id"` // TargetID(kind, name)
	Kind   TargetKind        `json:"kind"`
	Name   string            `json:"name"`   // normalized: lowercase DNS name without trailing dot, or canonical IP literal
	Inputs []string          `json:"inputs"` // original operator inputs that normalized to Name (sorted, deduplicated)
	Labels map[string]string `json:"labels,omitempty"`
}

// Endpoint is a concrete network address a probe connected to.
type Endpoint struct {
	ID        string    `json:"id"` // EndpointID(transport, address, port)
	Transport Transport `json:"transport"`
	Address   string    `json:"address"` // canonical IP literal (netip), no zone
	Port      int       `json:"port"`
}

// Reason explains a non-observed state or other outcome. Codes are dotted or
// underscored lowercase tokens; the well-known codes are listed in the
// specification. Detail is free text and never parsed.
type Reason struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// Observation is one probe attempt. Exactly one protocol payload is present,
// selected by Protocol.
type Observation struct {
	ID          string           `json:"id"` // ObservationID(run, target, endpoint, protocol, profile, sequence)
	TargetID    string           `json:"target_id"`
	EndpointID  string           `json:"endpoint_id,omitempty"` // absent when no endpoint exists (e.g. name resolution)
	Protocol    Protocol         `json:"protocol"`
	Profile     string           `json:"profile"`  // probe profile name, e.g. "tls13-hybrid"
	Sequence    int              `json:"sequence"` // distinguishes repeated attempts with the same profile
	StartedAt   time.Time        `json:"started_at"`
	CompletedAt time.Time        `json:"completed_at"`
	State       ObservationState `json:"state"`
	Reason      *Reason          `json:"reason,omitempty"` // required unless State is observed
	Limitations []string         `json:"limitations,omitempty"`

	DNS *DNSObservation `json:"dns,omitempty"`
	TLS *TLSObservation `json:"tls,omitempty"`
}

// DNSObservation is the payload of a name-resolution attempt.
type DNSObservation struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"` // canonical IP literals, sorted; required when observed
}

// IANAValue is an identifier from an IANA registry, with its registered name
// when one is known.
type IANAValue struct {
	Code uint16 `json:"code"`
	Name string `json:"name,omitempty"`
}

// TLSConfig is a TLS client configuration. Order is significant (preference).
// A nil slice means "library default / not constrained"; it is not an empty
// offer.
type TLSConfig struct {
	ServerName       string      `json:"server_name,omitempty"` // SNI sent; empty means none
	Versions         []IANAValue `json:"versions,omitempty"`
	CipherSuites     []IANAValue `json:"cipher_suites,omitempty"`
	Groups           []IANAValue `json:"groups,omitempty"`
	SignatureSchemes []IANAValue `json:"signature_schemes,omitempty"`
	ALPN             []string    `json:"alpn,omitempty"`
}

// TLSObservation separates what was asked for, what the client could actually
// offer after library and mode filtering, and what was negotiated.
type TLSObservation struct {
	Requested  TLSConfig      `json:"requested"`
	Effective  *TLSConfig     `json:"effective,omitempty"` // nil when the effective offer is not known
	Negotiated *TLSNegotiated `json:"negotiated,omitempty"`
}

// TLSNegotiated holds values read from the completed handshake. Values the
// client library does not expose (notably the peer's signature scheme) are
// absent and recorded as run limitations; they are never inferred.
type TLSNegotiated struct {
	Version           IANAValue  `json:"version"`
	CipherSuite       IANAValue  `json:"cipher_suite"`
	Group             *IANAValue `json:"group,omitempty"` // absent when no (EC)DHE/KEM group was used
	ALPN              string     `json:"alpn,omitempty"`
	HelloRetryRequest bool       `json:"hello_retry_request"`
	ECHAccepted       bool       `json:"ech_accepted"`
	Resumed           bool       `json:"resumed"`
	PeerCertificates  []string   `json:"peer_certificates"` // certificate IDs, in the order presented (leaf first)
}

// Certificate is an X.509 certificate asset, content-addressed by full DER.
type Certificate struct {
	ID                   string            `json:"id"`  // "cert:sha256:" + hex(SHA-256(DER))
	DER                  []byte            `json:"der"` // base64 in JSON
	KeyID                string            `json:"key_id"`
	SignatureAlgorithmID string            `json:"signature_algorithm_id"`
	Subject              string            `json:"subject"`
	Issuer               string            `json:"issuer"`
	SerialNumber         string            `json:"serial_number"` // lowercase hex, no sign
	NotBefore            time.Time         `json:"not_before"`
	NotAfter             time.Time         `json:"not_after"`
	DNSNames             []string          `json:"dns_names,omitempty"`
	IPAddresses          []string          `json:"ip_addresses,omitempty"`
	BasicConstraints     *BasicConstraints `json:"basic_constraints,omitempty"` // absent when the extension is absent
	KeyUsage             []string          `json:"key_usage,omitempty"`
	ExtKeyUsage          []string          `json:"ext_key_usage,omitempty"`
	SubjectKeyID         string            `json:"subject_key_id,omitempty"`   // hex
	AuthorityKeyID       string            `json:"authority_key_id,omitempty"` // hex
}

// BasicConstraints mirrors the X.509 extension when present. Being a CA is a
// certificate fact; acting as a CA on a path is a path fact.
type BasicConstraints struct {
	IsCA       bool `json:"is_ca"`
	MaxPathLen *int `json:"max_path_len,omitempty"`
}

// PublicKey is a key asset, content-addressed by DER SubjectPublicKeyInfo.
type PublicKey struct {
	ID          string `json:"id"` // "key:sha256:" + hex(SHA-256(SPKI DER))
	AlgorithmID string `json:"algorithm_id"`
	Size        int    `json:"size,omitempty"` // bits, when meaningful
}

// Algorithm is a canonical algorithm asset; see algorithms.go for the IDs.
type Algorithm struct {
	ID           string             `json:"id"` // "alg:" + canonical name
	Name         string             `json:"name"`
	Family       string             `json:"family"`
	Primitive    AlgorithmPrimitive `json:"primitive"`
	Curve        string             `json:"curve,omitempty"`         // e.g. "P-256", "Curve25519"
	ParameterSet string             `json:"parameter_set,omitempty"` // e.g. "768", "65"
	OID          string             `json:"oid,omitempty"`
	IANA         []IANAReference    `json:"iana,omitempty"`
	Components   []string           `json:"components,omitempty"` // algorithm IDs combined by a combiner, in construction order
}

// IANAReference ties an algorithm to a code point in a named IANA registry.
type IANAReference struct {
	Registry IANARegistry `json:"registry"`
	Code     uint16       `json:"code"`
	Name     string       `json:"name"`
}

// TrustProfile is a named, versioned set of trust anchors with provenance.
type TrustProfile struct {
	ID          string           `json:"id"` // TrustProfileID(kind, name, source digest)
	Kind        TrustProfileKind `json:"kind"`
	Name        string           `json:"name"`
	Version     string           `json:"version,omitempty"`
	Source      TrustSource      `json:"source"`
	AnchorCount int              `json:"anchor_count"`
	Constraints []string         `json:"constraints,omitempty"` // upstream constraints recorded as metadata (not necessarily evaluated)
	Limitations []string         `json:"limitations,omitempty"`
}

// TrustSource is the provenance of a trust profile.
type TrustSource struct {
	URL         string     `json:"url,omitempty"`
	Commit      string     `json:"commit,omitempty"`
	RetrievedAt *time.Time `json:"retrieved_at,omitempty"`
	Digest      string     `json:"digest"` // "sha256:" + hex of the anchor inputs
	License     string     `json:"license,omitempty"`
}

// TrustPath is one constructed path from a presented leaf to an anchor of a
// trust profile. It is distinct from the presented chain and from any
// prediction of browser behaviour.
type TrustPath struct {
	ID             string      `json:"id"` // TrustPathID(observation, profile, verifier, certificates)
	ObservationID  string      `json:"observation_id"`
	TrustProfileID string      `json:"trust_profile_id"`
	Certificates   []string    `json:"certificates"` // leaf → anchor, order significant
	Verifier       Verifier    `json:"verifier"`
	ValidationTime time.Time   `json:"validation_time"`
	Status         PathStatus  `json:"status"`
	Checks         []PathCheck `json:"checks,omitempty"`
	Limitations    []string    `json:"limitations,omitempty"`
}

// Verifier identifies the path builder.
type Verifier struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// PathCheck is one check applied to a trust path.
type PathCheck struct {
	Name   string      `json:"name"` // e.g. "signature", "validity", "hostname", "constraints"
	Result CheckResult `json:"result"`
	Detail string      `json:"detail,omitempty"`
}

// Relationship is a typed, deduplicated edge between two entity IDs.
type Relationship struct {
	Type RelationshipType `json:"type"`
	From string           `json:"from"`
	To   string           `json:"to"`
}
