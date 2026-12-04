package evidence

// Closed vocabularies. Each enum lists its values in one place so that
// validation, the JSON Schema sync test and documentation agree. Adding a value
// is a minor-version change; removing or renaming one is a major-version change.

// Kind discriminates the two document kinds that share this contract.
type Kind string

const (
	KindEvidence   Kind = "evidence"
	KindAssessment Kind = "assessment"
)

// ObservationState is the outcome of one probe attempt.
type ObservationState string

const (
	// StateObserved: the attempt completed and produced a protocol result.
	StateObserved ObservationState = "observed"
	// StateRejected: the peer positively and attributably refused the
	// requested configuration (for example a protocol_version alert). It says
	// nothing about configurations that were not requested.
	StateRejected ObservationState = "rejected"
	// StateInconclusive: the attempt reached the peer but the result is
	// ambiguous (timeout mid-handshake, EOF, unclassified error, parse failure).
	StateInconclusive ObservationState = "inconclusive"
	// StateUnreachable: no protocol exchange occurred (name resolution failed,
	// connection refused, connect timeout, network unreachable).
	StateUnreachable ObservationState = "unreachable"
	// StateUnsupportedByScanner: the scanner cannot make this attempt in its
	// current build or operating mode (for example an algorithm excluded by
	// FIPS 140-3 mode, or SSL 3.0 which Go's client does not implement).
	StateUnsupportedByScanner ObservationState = "unsupported_by_scanner"
	// StateNotAttempted: the attempt was in scope but deliberately not made
	// (budget, cancellation, a failed prerequisite).
	StateNotAttempted ObservationState = "not_attempted"
)

// ObservationStates lists every state in documentation order.
var ObservationStates = []ObservationState{StateObserved, StateRejected, StateInconclusive, StateUnreachable, StateUnsupportedByScanner, StateNotAttempted}

// Outcome is the result of evaluating one rule against one scope.
type Outcome string

const (
	OutcomePass          Outcome = "pass"
	OutcomeFail          Outcome = "fail"
	OutcomeIndeterminate Outcome = "indeterminate" // evidence is missing or ambiguous
	OutcomeNotApplicable Outcome = "not_applicable"
	OutcomeNotEvaluated  Outcome = "not_evaluated" // the rule was not run (disabled, prerequisite missing)
)

// Outcomes lists every outcome in documentation order.
var Outcomes = []Outcome{OutcomePass, OutcomeFail, OutcomeIndeterminate, OutcomeNotApplicable, OutcomeNotEvaluated}

// Protocol is the discriminator that selects an observation's typed payload.
type Protocol string

const (
	ProtocolDNS Protocol = "dns"
	ProtocolTLS Protocol = "tls"
)

// Protocols lists every protocol.
var Protocols = []Protocol{ProtocolDNS, ProtocolTLS}

// TargetKind says how a target was named.
type TargetKind string

const (
	TargetDNSName   TargetKind = "dns_name"
	TargetIPAddress TargetKind = "ip_address"
)

// TargetKinds lists every target kind.
var TargetKinds = []TargetKind{TargetDNSName, TargetIPAddress}

// Transport of an endpoint.
type Transport string

const TransportTCP Transport = "tcp"

// Transports lists every transport.
var Transports = []Transport{TransportTCP}

// CapabilityStatus says whether the scanner could exercise a feature in this run.
type CapabilityStatus string

const (
	CapabilityAvailable   CapabilityStatus = "available"
	CapabilityUnavailable CapabilityStatus = "unavailable" // not implemented by this build
	CapabilityRestricted  CapabilityStatus = "restricted"  // implemented but disabled by mode or configuration
)

// CapabilityStatuses lists every capability status.
var CapabilityStatuses = []CapabilityStatus{CapabilityAvailable, CapabilityUnavailable, CapabilityRestricted}

// Completeness of a run.
type Completeness string

const (
	CompletenessComplete Completeness = "complete"
	CompletenessPartial  Completeness = "partial" // some attempts truncated or not made; see Truncations
	CompletenessAborted  Completeness = "aborted" // the run stopped early (cancellation, fatal error)
)

// Completenesses lists every completeness value.
var Completenesses = []Completeness{CompletenessComplete, CompletenessPartial, CompletenessAborted}

// FIPS140Mode is the scanner's own operating mode (the GODEBUG fips140
// setting). It is not a statement about module validation or the remote peer.
type FIPS140Mode string

const (
	FIPS140Off  FIPS140Mode = "off"
	FIPS140On   FIPS140Mode = "on"
	FIPS140Only FIPS140Mode = "only"
)

// FIPS140Modes lists every mode.
var FIPS140Modes = []FIPS140Mode{FIPS140Off, FIPS140On, FIPS140Only}

// TrustProfileKind says where a trust profile's anchors came from.
type TrustProfileKind string

const (
	TrustReferenceDataset TrustProfileKind = "reference_dataset" // e.g. the Chrome Root Store, embedded with provenance; not a verifier
	TrustSystem           TrustProfileKind = "system"            // the host OS store; never labelled as a browser store
	TrustUserProvided     TrustProfileKind = "user_provided"     // a PEM bundle supplied by the operator
)

// TrustProfileKinds lists every trust profile kind.
var TrustProfileKinds = []TrustProfileKind{TrustReferenceDataset, TrustSystem, TrustUserProvided}

// PathStatus is the result of building and checking one trust path.
type PathStatus string

const (
	PathValid         PathStatus = "valid"
	PathInvalid       PathStatus = "invalid"
	PathIndeterminate PathStatus = "indeterminate"
)

// PathStatuses lists every path status.
var PathStatuses = []PathStatus{PathValid, PathInvalid, PathIndeterminate}

// CheckResult is the result of one check on a trust path.
type CheckResult string

const (
	CheckPassed     CheckResult = "passed"
	CheckFailed     CheckResult = "failed"
	CheckNotChecked CheckResult = "not_checked"
)

// CheckResults lists every check result.
var CheckResults = []CheckResult{CheckPassed, CheckFailed, CheckNotChecked}

// RelationshipType names a typed edge between two entities. Edges already
// expressed by typed fields (a certificate's key, a key's algorithm, a
// presented chain) are not duplicated as relationships.
type RelationshipType string

const (
	// RelResolvesTo: target → endpoint, from an observed name resolution or
	// from a literal IP target.
	RelResolvesTo RelationshipType = "resolves_to"
	// RelIssuedBy: certificate → certificate, asserted only when the subject's
	// signature verified under the issuer's public key.
	RelIssuedBy RelationshipType = "issued_by"
)

// RelationshipTypes lists every relationship type.
var RelationshipTypes = []RelationshipType{RelResolvesTo, RelIssuedBy}

// Severity of a finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Severities lists every severity.
var Severities = []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}

// Lifecycle distinguishes a requirement that is announced (with an intended
// effective date) from one already in effect. It is not a separate truth
// value: an announced rule still yields pass, fail or indeterminate.
type Lifecycle string

const (
	LifecycleAnnounced Lifecycle = "announced"
	LifecycleEffective Lifecycle = "effective"
)

// Lifecycles lists every lifecycle value.
var Lifecycles = []Lifecycle{LifecycleAnnounced, LifecycleEffective}

// AlgorithmPrimitive classifies an algorithm asset.
type AlgorithmPrimitive string

const (
	PrimitiveSignature AlgorithmPrimitive = "signature"
	PrimitiveKeyAgree  AlgorithmPrimitive = "key-agree"
	PrimitiveKEM       AlgorithmPrimitive = "kem"
	PrimitivePKE       AlgorithmPrimitive = "pke"
	PrimitiveCombiner  AlgorithmPrimitive = "combiner" // hybrid construction of other algorithms
	PrimitiveUnknown   AlgorithmPrimitive = "unknown"
)

// AlgorithmPrimitives lists every primitive.
var AlgorithmPrimitives = []AlgorithmPrimitive{PrimitiveSignature, PrimitiveKeyAgree, PrimitiveKEM, PrimitivePKE, PrimitiveCombiner, PrimitiveUnknown}

// IANARegistry names the IANA registry an identifier belongs to.
type IANARegistry string

const (
	RegistryTLSVersion         IANARegistry = "tls-version"
	RegistryTLSCipherSuite     IANARegistry = "tls-cipher-suite"
	RegistryTLSSupportedGroup  IANARegistry = "tls-supported-group"
	RegistryTLSSignatureScheme IANARegistry = "tls-signature-scheme"
)

// IANARegistries lists every registry.
var IANARegistries = []IANARegistry{RegistryTLSVersion, RegistryTLSCipherSuite, RegistryTLSSupportedGroup, RegistryTLSSignatureScheme}

// IssueSeverity is the level of a validation issue.
type IssueSeverity string

const (
	IssueError   IssueSeverity = "error"
	IssueWarning IssueSeverity = "warning"
)
