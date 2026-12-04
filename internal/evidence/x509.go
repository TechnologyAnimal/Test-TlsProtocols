package evidence

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// CertificateAssets derives the certificate, public-key and algorithm assets
// for a parsed certificate. It records facts only; it does not evaluate trust.
// Algorithms the vocabulary cannot name get OID-based IDs and an "unknown"
// primitive rather than a guess.
func CertificateAssets(c *x509.Certificate) (Certificate, PublicKey, []Algorithm) {
	keyAlg := keyAlgorithmID(c)
	sigAlg := signatureAlgorithmID(c)
	key := PublicKey{ID: KeyID(c.RawSubjectPublicKeyInfo), AlgorithmID: keyAlg, Size: keySize(c)}
	cert := Certificate{
		ID:                   CertificateID(c.Raw),
		DER:                  c.Raw,
		KeyID:                key.ID,
		SignatureAlgorithmID: sigAlg,
		Subject:              c.Subject.String(),
		Issuer:               c.Issuer.String(),
		SerialNumber:         serialHex(c),
		NotBefore:            c.NotBefore.UTC(),
		NotAfter:             c.NotAfter.UTC(),
		DNSNames:             c.DNSNames,
		KeyUsage:             keyUsageNames(c.KeyUsage),
		ExtKeyUsage:          extKeyUsageNames(c),
		SubjectKeyID:         hex.EncodeToString(c.SubjectKeyId),
		AuthorityKeyID:       hex.EncodeToString(c.AuthorityKeyId),
	}
	for _, ip := range c.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			cert.IPAddresses = append(cert.IPAddresses, a.Unmap().String())
		}
	}
	if c.BasicConstraintsValid {
		bc := &BasicConstraints{IsCA: c.IsCA}
		if c.IsCA && (c.MaxPathLen > 0 || c.MaxPathLenZero) {
			n := c.MaxPathLen
			bc.MaxPathLen = &n
		}
		cert.BasicConstraints = bc
	}
	algs := AlgorithmClosure(keyAlg, sigAlg)
	for _, id := range []string{keyAlg, sigAlg} {
		if _, ok := algorithmTable[id]; !ok {
			algs = append(algs, Algorithm{ID: id, Name: strings.TrimPrefix(id, PrefixAlgorithm), Family: "unknown", Primitive: PrimitiveUnknown, OID: oidFromID(id)})
		}
	}
	return cert, key, algs
}

func serialHex(c *x509.Certificate) string {
	if c.SerialNumber == nil {
		return ""
	}
	s := c.SerialNumber.Text(16)
	return strings.TrimPrefix(s, "-")
}

var curveByOID = map[string]string{
	"1.2.840.10045.3.1.7": "alg:ec:p-256",
	"1.3.132.0.34":        "alg:ec:p-384",
	"1.3.132.0.35":        "alg:ec:p-521",
	"1.3.132.0.10":        "alg:ec:secp256k1",
}

var keyByOID = map[string]string{
	"1.2.840.113549.1.1.1":    "alg:rsa",
	"1.3.101.112":             "alg:ed25519",
	"2.16.840.1.101.3.4.3.17": "alg:ml-dsa-44",
	"2.16.840.1.101.3.4.3.18": "alg:ml-dsa-65",
	"2.16.840.1.101.3.4.3.19": "alg:ml-dsa-87",
}

const oidECPublicKey = "1.2.840.10045.2.1"

// keyAlgorithmID reads the SPKI AlgorithmIdentifier directly, so the result
// does not depend on which key types the x509 package models.
func keyAlgorithmID(c *x509.Certificate) string {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) != 0 {
		return "alg:key:unparsed"
	}
	oid := spki.Algorithm.Algorithm.String()
	if oid == oidECPublicKey {
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err == nil {
			if id, ok := curveByOID[curve.String()]; ok {
				return id
			}
			return "alg:ec:oid:" + curve.String()
		}
		return "alg:ec:unparsed"
	}
	if id, ok := keyByOID[oid]; ok {
		return id
	}
	return "alg:key:oid:" + oid
}

var sigByGo = map[x509.SignatureAlgorithm]string{
	x509.ECDSAWithSHA1: "alg:sig:ecdsa-sha1", x509.ECDSAWithSHA256: "alg:sig:ecdsa-sha256",
	x509.ECDSAWithSHA384: "alg:sig:ecdsa-sha384", x509.ECDSAWithSHA512: "alg:sig:ecdsa-sha512",
	x509.SHA1WithRSA: "alg:sig:rsa-pkcs1-sha1", x509.SHA256WithRSA: "alg:sig:rsa-pkcs1-sha256",
	x509.SHA384WithRSA: "alg:sig:rsa-pkcs1-sha384", x509.SHA512WithRSA: "alg:sig:rsa-pkcs1-sha512",
	x509.SHA256WithRSAPSS: "alg:sig:rsa-pss-sha256", x509.SHA384WithRSAPSS: "alg:sig:rsa-pss-sha384",
	x509.SHA512WithRSAPSS: "alg:sig:rsa-pss-sha512", x509.PureEd25519: "alg:sig:ed25519",
	x509.MLDSA44: "alg:sig:ml-dsa-44", x509.MLDSA65: "alg:sig:ml-dsa-65", x509.MLDSA87: "alg:sig:ml-dsa-87",
}

func signatureAlgorithmID(c *x509.Certificate) string {
	if id, ok := sigByGo[c.SignatureAlgorithm]; ok {
		return id
	}
	var ai pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(c.RawSignatureAlgorithm, &ai); err == nil && len(rest) == 0 {
		return "alg:sig:oid:" + ai.Algorithm.String()
	}
	return "alg:sig:unparsed"
}

func oidFromID(id string) string {
	if i := strings.Index(id, ":oid:"); i >= 0 {
		return id[i+len(":oid:"):]
	}
	return ""
}

func keySize(c *x509.Certificate) int {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	}
	return 0
}

func keyUsageNames(ku x509.KeyUsage) []string {
	names := []string{"digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"}
	var out []string
	for i, n := range names {
		if ku&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

var ekuNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny: "any", x509.ExtKeyUsageServerAuth: "server_auth", x509.ExtKeyUsageClientAuth: "client_auth",
	x509.ExtKeyUsageCodeSigning: "code_signing", x509.ExtKeyUsageEmailProtection: "email_protection",
	x509.ExtKeyUsageTimeStamping: "time_stamping", x509.ExtKeyUsageOCSPSigning: "ocsp_signing",
}

func extKeyUsageNames(c *x509.Certificate) []string {
	var out []string
	for _, u := range c.ExtKeyUsage {
		if n, ok := ekuNames[u]; ok {
			out = append(out, n)
		} else {
			out = append(out, "go:"+strconv.Itoa(int(u)))
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		out = append(out, "oid:"+oid.String())
	}
	return out
}
