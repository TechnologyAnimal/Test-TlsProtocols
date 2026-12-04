package evidence

import (
	"cmp"
	"slices"
)

// Canonical algorithm vocabulary. IDs are stable, lowercase and explicit.
// Aliases (for example secp256r1, prime256v1 and P-256) map to one ID, and
// distinct algorithms never share one. The table is closed: an algorithm the
// scanner cannot name is represented by an OID-based ID (alg:key:oid:…,
// alg:sig:oid:…) or an IANA code (alg:kex:iana:…), never guessed.
//
// Naming:
//   - alg:ec:<curve>, alg:rsa, alg:ed25519, alg:ml-dsa-<n>: public-key
//     algorithms of certificate keys
//   - alg:sig:<scheme>: certificate signature algorithms
//   - alg:kex:<group>: TLS key-exchange groups, including hybrids
//   - alg:kem:<name>: KEM components of hybrid groups

var algorithmTable = func() map[string]Algorithm {
	gr := func(code uint16, name string) []IANAReference {
		return []IANAReference{{Registry: RegistryTLSSupportedGroup, Code: code, Name: name}}
	}
	all := []Algorithm{
		// Public-key algorithms (certificate keys).
		{ID: "alg:ec:p-256", Name: "ECDSA P-256", Family: "ECDSA", Primitive: PrimitiveSignature, Curve: "P-256", OID: "1.2.840.10045.3.1.7"},
		{ID: "alg:ec:p-384", Name: "ECDSA P-384", Family: "ECDSA", Primitive: PrimitiveSignature, Curve: "P-384", OID: "1.3.132.0.34"},
		{ID: "alg:ec:p-521", Name: "ECDSA P-521", Family: "ECDSA", Primitive: PrimitiveSignature, Curve: "P-521", OID: "1.3.132.0.35"},
		{ID: "alg:ec:secp256k1", Name: "ECDSA secp256k1", Family: "ECDSA", Primitive: PrimitiveSignature, Curve: "secp256k1", OID: "1.3.132.0.10"},
		{ID: "alg:rsa", Name: "RSA", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.1"},
		{ID: "alg:ed25519", Name: "Ed25519", Family: "EdDSA", Primitive: PrimitiveSignature, Curve: "Ed25519", OID: "1.3.101.112"},
		{ID: "alg:ml-dsa-44", Name: "ML-DSA-44", Family: "ML-DSA", Primitive: PrimitiveSignature, ParameterSet: "44", OID: "2.16.840.1.101.3.4.3.17"},
		{ID: "alg:ml-dsa-65", Name: "ML-DSA-65", Family: "ML-DSA", Primitive: PrimitiveSignature, ParameterSet: "65", OID: "2.16.840.1.101.3.4.3.18"},
		{ID: "alg:ml-dsa-87", Name: "ML-DSA-87", Family: "ML-DSA", Primitive: PrimitiveSignature, ParameterSet: "87", OID: "2.16.840.1.101.3.4.3.19"},

		// Certificate signature algorithms.
		{ID: "alg:sig:ecdsa-sha256", Name: "ecdsa-with-SHA256", Family: "ECDSA", Primitive: PrimitiveSignature, OID: "1.2.840.10045.4.3.2"},
		{ID: "alg:sig:ecdsa-sha384", Name: "ecdsa-with-SHA384", Family: "ECDSA", Primitive: PrimitiveSignature, OID: "1.2.840.10045.4.3.3"},
		{ID: "alg:sig:ecdsa-sha512", Name: "ecdsa-with-SHA512", Family: "ECDSA", Primitive: PrimitiveSignature, OID: "1.2.840.10045.4.3.4"},
		{ID: "alg:sig:ecdsa-sha1", Name: "ecdsa-with-SHA1", Family: "ECDSA", Primitive: PrimitiveSignature, OID: "1.2.840.10045.4.1"},
		{ID: "alg:sig:rsa-pkcs1-sha256", Name: "sha256WithRSAEncryption", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.11"},
		{ID: "alg:sig:rsa-pkcs1-sha384", Name: "sha384WithRSAEncryption", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.12"},
		{ID: "alg:sig:rsa-pkcs1-sha512", Name: "sha512WithRSAEncryption", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.13"},
		{ID: "alg:sig:rsa-pkcs1-sha1", Name: "sha1WithRSAEncryption", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.5"},
		{ID: "alg:sig:rsa-pss-sha256", Name: "RSASSA-PSS SHA-256", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.10"},
		{ID: "alg:sig:rsa-pss-sha384", Name: "RSASSA-PSS SHA-384", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.10"},
		{ID: "alg:sig:rsa-pss-sha512", Name: "RSASSA-PSS SHA-512", Family: "RSA", Primitive: PrimitiveSignature, OID: "1.2.840.113549.1.1.10"},
		{ID: "alg:sig:ed25519", Name: "Ed25519", Family: "EdDSA", Primitive: PrimitiveSignature, Curve: "Ed25519", OID: "1.3.101.112"},
		{ID: "alg:sig:ml-dsa-44", Name: "ML-DSA-44", Family: "ML-DSA", Primitive: PrimitiveSignature, ParameterSet: "44", OID: "2.16.840.1.101.3.4.3.17"},
		{ID: "alg:sig:ml-dsa-65", Name: "ML-DSA-65", Family: "ML-DSA", Primitive: PrimitiveSignature, ParameterSet: "65", OID: "2.16.840.1.101.3.4.3.18"},
		{ID: "alg:sig:ml-dsa-87", Name: "ML-DSA-87", Family: "ML-DSA", Primitive: PrimitiveSignature, ParameterSet: "87", OID: "2.16.840.1.101.3.4.3.19"},

		// TLS key-exchange groups and KEM components.
		{ID: "alg:kex:secp256r1", Name: "secp256r1", Family: "ECDH", Primitive: PrimitiveKeyAgree, Curve: "P-256", IANA: gr(23, "secp256r1")},
		{ID: "alg:kex:secp384r1", Name: "secp384r1", Family: "ECDH", Primitive: PrimitiveKeyAgree, Curve: "P-384", IANA: gr(24, "secp384r1")},
		{ID: "alg:kex:secp521r1", Name: "secp521r1", Family: "ECDH", Primitive: PrimitiveKeyAgree, Curve: "P-521", IANA: gr(25, "secp521r1")},
		{ID: "alg:kex:x25519", Name: "x25519", Family: "ECDH", Primitive: PrimitiveKeyAgree, Curve: "Curve25519", IANA: gr(29, "x25519")},
		{ID: "alg:kex:x448", Name: "x448", Family: "ECDH", Primitive: PrimitiveKeyAgree, Curve: "Curve448", IANA: gr(30, "x448")},
		{ID: "alg:kex:mlkem512", Name: "MLKEM512", Family: "ML-KEM", Primitive: PrimitiveKEM, ParameterSet: "512", IANA: gr(512, "MLKEM512"), Components: []string{"alg:kem:ml-kem-512"}},
		{ID: "alg:kex:mlkem768", Name: "MLKEM768", Family: "ML-KEM", Primitive: PrimitiveKEM, ParameterSet: "768", IANA: gr(513, "MLKEM768"), Components: []string{"alg:kem:ml-kem-768"}},
		{ID: "alg:kex:mlkem1024", Name: "MLKEM1024", Family: "ML-KEM", Primitive: PrimitiveKEM, ParameterSet: "1024", IANA: gr(514, "MLKEM1024"), Components: []string{"alg:kem:ml-kem-1024"}},
		{ID: "alg:kex:secp256r1mlkem768", Name: "SecP256r1MLKEM768", Family: "hybrid", Primitive: PrimitiveCombiner, IANA: gr(4587, "SecP256r1MLKEM768"), Components: []string{"alg:kex:secp256r1", "alg:kem:ml-kem-768"}},
		{ID: "alg:kex:x25519mlkem768", Name: "X25519MLKEM768", Family: "hybrid", Primitive: PrimitiveCombiner, IANA: gr(4588, "X25519MLKEM768"), Components: []string{"alg:kem:ml-kem-768", "alg:kex:x25519"}},
		{ID: "alg:kex:secp384r1mlkem1024", Name: "SecP384r1MLKEM1024", Family: "hybrid", Primitive: PrimitiveCombiner, IANA: gr(4589, "SecP384r1MLKEM1024"), Components: []string{"alg:kex:secp384r1", "alg:kem:ml-kem-1024"}},
		{ID: "alg:kem:ml-kem-512", Name: "ML-KEM-512", Family: "ML-KEM", Primitive: PrimitiveKEM, ParameterSet: "512", OID: "2.16.840.1.101.3.4.4.1"},
		{ID: "alg:kem:ml-kem-768", Name: "ML-KEM-768", Family: "ML-KEM", Primitive: PrimitiveKEM, ParameterSet: "768", OID: "2.16.840.1.101.3.4.4.2"},
		{ID: "alg:kem:ml-kem-1024", Name: "ML-KEM-1024", Family: "ML-KEM", Primitive: PrimitiveKEM, ParameterSet: "1024", OID: "2.16.840.1.101.3.4.4.3"},
	}
	m := make(map[string]Algorithm, len(all))
	for _, a := range all {
		if _, dup := m[a.ID]; dup {
			panic("evidence: duplicate algorithm " + a.ID)
		}
		m[a.ID] = a
	}
	return m
}()

// KnownAlgorithm returns the canonical definition of a table algorithm.
func KnownAlgorithm(id string) (Algorithm, bool) {
	a, ok := algorithmTable[id]
	if ok {
		a.IANA = slices.Clone(a.IANA)
		a.Components = slices.Clone(a.Components)
	}
	return a, ok
}

// AlgorithmClosure returns the definitions of ids and, recursively, their
// components, deduplicated and sorted by ID. Unknown IDs are skipped.
func AlgorithmClosure(ids ...string) []Algorithm {
	seen := map[string]bool{}
	var out []Algorithm
	var visit func(string)
	visit = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		a, ok := KnownAlgorithm(id)
		if !ok {
			return
		}
		out = append(out, a)
		for _, c := range a.Components {
			visit(c)
		}
	}
	for _, id := range ids {
		visit(id)
	}
	slices.SortFunc(out, func(a, b Algorithm) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// GroupAlgorithmID maps a TLS supported-group code point to its canonical
// algorithm ID. Unknown code points get an explicit IANA-code ID that is not
// in the table.
func GroupAlgorithmID(code uint16) (id string, known bool) {
	for _, a := range algorithmTable {
		for _, r := range a.IANA {
			if r.Registry == RegistryTLSSupportedGroup && r.Code == code {
				return a.ID, true
			}
		}
	}
	return "alg:kex:iana:" + hex16(code), false
}

// IANA display names. This package does not import crypto/tls (see
// docs/ARCHITECTURE.md); the tables are cross-checked against crypto/tls in
// tests. Groups and signature schemes use the IANA registry names, which
// differ from Go's identifiers.

var groupNames = map[uint16]string{
	23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448",
	512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
	4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
}

var signatureSchemeNames = map[uint16]string{
	0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
	0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
	0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
	0x0807: "ed25519", 0x0808: "ed448",
	0x0809: "rsa_pss_pss_sha256", 0x080a: "rsa_pss_pss_sha384", 0x080b: "rsa_pss_pss_sha512",
	0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}

var versionNames = map[uint16]string{
	0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}

var cipherSuiteNames = map[uint16]string{
	0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256", 0x1305: "TLS_AES_128_CCM_8_SHA256",
	0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xc009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xc00a: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xc023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xc027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	0xc007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0xc011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xc012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA", 0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
}

// Version returns the IANA value for a TLS protocol version.
func Version(code uint16) IANAValue { return IANAValue{Code: code, Name: versionNames[code]} }

// Group returns the IANA value for a TLS supported group.
func Group(code uint16) IANAValue { return IANAValue{Code: code, Name: groupNames[code]} }

// SignatureScheme returns the IANA value for a TLS signature scheme.
func SignatureScheme(code uint16) IANAValue {
	return IANAValue{Code: code, Name: signatureSchemeNames[code]}
}

// CipherSuite returns the IANA value for a TLS cipher suite. Unknown suites
// get no name rather than a placeholder.
func CipherSuite(code uint16) IANAValue { return IANAValue{Code: code, Name: cipherSuiteNames[code]} }

func hex16(v uint16) string {
	const digits = "0123456789abcdef"
	return string([]byte{'0', 'x', digits[v>>12&0xf], digits[v>>8&0xf], digits[v>>4&0xf], digits[v&0xf]})
}
