package evidence_test

// CycloneDX 1.7 projection proof (ADR-003, docs/specifications/cyclonedx.md).
//
// This is a test-only proof that the native evidence carries what a CBOM
// needs, and that the documented mapping produces a document that is both
// schema-valid against the pinned official 1.7.2 schemas and semantically
// correct. The production exporter (internal/cbom, PR-7) will promote this
// code. The evidence package itself imports no CycloneDX types.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/santhosh-tekuri/jsonschema/v6"

	ev "github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

const (
	cdxSchemaDir = "testdata/cyclonedx/1.7.2"
	propNS       = "ttp:" // provisional extension namespace, documented in cyclonedx.md
)

// bomRef derives a bom-ref from a native ID. The "bom:" prefix keeps bom-refs
// distinct from native IDs and from fingerprint values.
func bomRef(id string) string { return "bom:" + id }

var cdxFamily = map[string]string{"ECDSA": "ECDSA", "ECDH": "ECDH", "ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "EdDSA": "EdDSA"}

var cdxCurve = map[string]string{"P-256": "nist/P-256", "P-384": "nist/P-384", "P-521": "nist/P-521",
	"Curve25519": "other/Curve25519", "Ed25519": "other/Ed25519", "secp256k1": "secg/secp256k1"}

func cdxAlgorithm(a ev.Algorithm) cdx.Component {
	props := &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitive(a.Primitive), ParameterSetIdentifier: a.ParameterSet}
	props.AlgorithmFamily = cdxFamily[a.Family]
	switch {
	case strings.HasPrefix(a.ID, "alg:sig:rsa-pkcs1"):
		props.AlgorithmFamily = "RSASSA-PKCS1"
	case strings.HasPrefix(a.ID, "alg:sig:rsa-pss"):
		props.AlgorithmFamily = "RSASSA-PSS"
	}
	props.EllipticCurve = cdxCurve[a.Curve] // unknown curves are omitted, never guessed
	cp := &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: props}
	if !strings.HasPrefix(a.ID, "alg:ec:") { // the native OID of alg:ec:* names the curve, not the algorithm: omitted as ambiguous
		cp.OID = a.OID
	}
	p := []cdx.Property{{Name: propNS + "evidence:id", Value: a.ID}}
	for _, r := range a.IANA {
		p = append(p, cdx.Property{Name: propNS + "iana:" + string(r.Registry) + ":name", Value: r.Name},
			cdx.Property{Name: propNS + "iana:" + string(r.Registry) + ":code", Value: fmt.Sprintf("0x%04X", r.Code)})
	}
	return cdx.Component{BOMRef: bomRef(a.ID), Type: cdx.ComponentTypeCryptographicAsset, Name: a.Name, CryptoProperties: cp, Properties: &p}
}

func cdxUUID(runID string) string {
	b, _ := hex.DecodeString(strings.TrimPrefix(runID, ev.PrefixRun))
	b[6] = b[6]&0x0f | 0x80 // version 8 (custom, derived)
	b[8] = b[8]&0x3f | 0x80 // RFC 9562 variant
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func projectCBOM(e *ev.Evidence) *cdx.BOM {
	var comps []cdx.Component
	for _, a := range e.Algorithms {
		comps = append(comps, cdxAlgorithm(a))
	}
	for _, k := range e.Keys {
		size := k.Size
		rm := &cdx.RelatedCryptoMaterialProperties{Type: cdx.RelatedCryptoMaterialTypePublicKey,
			Fingerprint:                &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: strings.TrimPrefix(k.ID, ev.PrefixKey)},
			RelatedCryptographicAssets: &[]cdx.RelatedCryptographicAsset{{Type: "algorithm", Ref: bomRef(k.AlgorithmID)}}}
		if size > 0 {
			rm.Size = &size
		}
		comps = append(comps, cdx.Component{BOMRef: bomRef(k.ID), Type: cdx.ComponentTypeCryptographicAsset,
			Name:             "public key " + strings.TrimPrefix(k.ID, ev.PrefixKey)[:16],
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial, RelatedCryptoMaterialProperties: rm},
			Properties:       &[]cdx.Property{{Name: propNS + "evidence:id", Value: k.ID}}})
	}
	for _, c := range e.Certificates {
		comps = append(comps, cdx.Component{BOMRef: bomRef(c.ID), Type: cdx.ComponentTypeCryptographicAsset, Name: c.Subject,
			Hashes: &[]cdx.Hash{{Algorithm: cdx.HashAlgoSHA256, Value: strings.TrimPrefix(c.ID, ev.PrefixCertificate)}},
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate,
				CertificateProperties: &cdx.CertificateProperties{SerialNumber: c.SerialNumber, SubjectName: c.Subject, IssuerName: c.Issuer,
					NotValidBefore: c.NotBefore.UTC().Format(time.RFC3339), NotValidAfter: c.NotAfter.UTC().Format(time.RFC3339),
					CertificateFormat: "X.509", CertificateFileExtension: "der",
					RelatedCryptographicAssets: &[]cdx.RelatedCryptographicAsset{{Type: "publicKey", Ref: bomRef(c.KeyID)}, {Type: "signatureAlgorithm", Ref: bomRef(c.SignatureAlgorithmID)}}}},
			Properties: &[]cdx.Property{{Name: propNS + "evidence:id", Value: c.ID}}})
	}

	endpoints := map[string]ev.Endpoint{}
	for _, x := range e.Endpoints {
		endpoints[x.ID] = x
	}
	targetsOf := map[string][]string{}
	for _, r := range e.Relationships {
		if r.Type == ev.RelResolvesTo {
			for _, t := range e.Targets {
				if t.ID == r.From {
					targetsOf[r.To] = append(targetsOf[r.To], t.Name)
				}
			}
		}
	}
	deps := map[string][]string{}
	svcSeen := map[string]bool{}
	var svcs []cdx.Service
	for _, o := range e.Observations {
		// Only observed handshakes are projected; other states have no CBOM meaning.
		if o.Protocol != ev.ProtocolTLS || o.State != ev.StateObserved {
			continue
		}
		n, ep := o.TLS.Negotiated, endpoints[o.EndpointID]
		addr := fmt.Sprintf("%s:%d", ep.Address, ep.Port)
		if strings.Contains(ep.Address, ":") {
			addr = fmt.Sprintf("[%s]:%d", ep.Address, ep.Port)
		}
		suite := cdx.CipherSuite{Name: n.CipherSuite.Name, Identifiers: &[]string{fmt.Sprintf("0x%02X", n.CipherSuite.Code>>8), fmt.Sprintf("0x%02X", n.CipherSuite.Code&0xff)}}
		related := []cdx.RelatedCryptographicAsset{}
		if len(n.PeerCertificates) > 0 {
			related = append(related, cdx.RelatedCryptographicAsset{Type: "certificate", Ref: bomRef(n.PeerCertificates[0])})
		}
		if n.Group != nil {
			// tlsGroups lists only the group observed as accepted (PKIC semantics:
			// supported set), never groups that were merely offered.
			suite.TLSGroups = &[]string{n.Group.Name}
			gid, _ := ev.GroupAlgorithmID(n.Group.Code)
			related = append(related, cdx.RelatedCryptographicAsset{Type: "keyExchange", Ref: bomRef(gid)})
			deps[bomRef(o.ID)] = append(deps[bomRef(o.ID)], bomRef(gid))
		}
		for _, c := range n.PeerCertificates {
			deps[bomRef(o.ID)] = append(deps[bomRef(o.ID)], bomRef(c))
		}
		props := []cdx.Property{{Name: propNS + "evidence:id", Value: o.ID}, {Name: propNS + "tls:profile", Value: o.Profile}}
		if sn := o.TLS.Requested.ServerName; sn != "" {
			props = append(props, cdx.Property{Name: propNS + "tls:server_name", Value: sn})
		}
		comps = append(comps, cdx.Component{BOMRef: bomRef(o.ID), Type: cdx.ComponentTypeCryptographicAsset,
			Name: n.Version.Name + " at " + addr,
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol, ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type: cdx.CryptoProtocolTypeTLS, Version: strings.TrimPrefix(n.Version.Name, "TLS "),
				CipherSuites: &[]cdx.CipherSuite{suite}, RelatedCryptographicAssets: &related}},
			Properties: &props})
		deps[bomRef(ep.ID)] = append(deps[bomRef(ep.ID)], bomRef(o.ID))
		if !svcSeen[ep.ID] {
			svcSeen[ep.ID] = true
			sp := []cdx.Property{{Name: propNS + "evidence:id", Value: ep.ID}, {Name: propNS + "endpoint:address", Value: ep.Address},
				{Name: propNS + "endpoint:port", Value: fmt.Sprint(ep.Port)}}
			for _, name := range slices.Sorted(slices.Values(targetsOf[ep.ID])) {
				sp = append(sp, cdx.Property{Name: propNS + "target:name", Value: name})
			}
			svcs = append(svcs, cdx.Service{BOMRef: bomRef(ep.ID), Name: addr, Endpoints: &[]string{"tcp://" + addr}, Properties: &sp})
		}
	}
	for _, a := range e.Algorithms {
		for _, c := range a.Components {
			deps[bomRef(a.ID)] = append(deps[bomRef(a.ID)], bomRef(c))
		}
	}

	slices.SortFunc(comps, func(a, b cdx.Component) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	slices.SortFunc(svcs, func(a, b cdx.Service) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	var dl []cdx.Dependency
	for _, ref := range slices.Sorted(func(yield func(string) bool) {
		for k := range deps {
			if !yield(k) {
				return
			}
		}
	}) {
		on := slices.Compact(slices.Sorted(slices.Values(deps[ref])))
		dl = append(dl, cdx.Dependency{Ref: ref, Dependencies: &on})
	}

	bom := cdx.NewBOM()
	bom.SerialNumber = cdxUUID(e.Run.ID)
	bom.Metadata = &cdx.Metadata{Timestamp: e.Run.CompletedAt.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{Type: cdx.ComponentTypeApplication, Name: e.Run.Scanner.Name, Version: e.Run.Scanner.Version}}}}
	bom.Components, bom.Services, bom.Dependencies = &comps, &svcs, &dl
	return bom
}

func encodeCBOM(t *testing.T, bom *cdx.BOM) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	enc.SetEscapeHTML(false)
	mustT(t, enc.EncodeVersion(bom, cdx.SpecVersion1_7))
	return buf.Bytes()
}

// pinnedCDXSchema verifies the pinned schema files against SHA256SUMS before
// compiling them, so the validator cannot silently use different schemas.
func pinnedCDXSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	sums, err := os.Open(filepath.Join(cdxSchemaDir, "SHA256SUMS"))
	mustT(t, err)
	defer sums.Close()
	c := jsonschema.NewCompiler()
	sc := bufio.NewScanner(sums)
	n := 0
	for sc.Scan() {
		want, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			t.Fatalf("bad SHA256SUMS line %q", sc.Text())
		}
		b := readFixture(t, filepath.Join(cdxSchemaDir, name))
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != want {
			t.Fatalf("pinned schema %s does not match SHA256SUMS", name)
		}
		if !strings.HasSuffix(name, ".schema.json") {
			continue
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		mustT(t, err)
		mustT(t, c.AddResource("http://cyclonedx.org/schema/"+name, doc))
		n++
	}
	if n != 4 {
		t.Fatalf("expected 4 pinned schemas, found %d", n)
	}
	s, err := c.Compile("http://cyclonedx.org/schema/bom-1.7.schema.json")
	mustT(t, err)
	return s
}

var deprecated17 = []string{"curve", "signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef", "cryptoRefArray", "certificateExtension"}

// cbomProblems runs the semantic checks that schema validation cannot express.
func cbomProblems(doc map[string]any, e *ev.Evidence) []string {
	var probs []string
	bad := func(f string, a ...any) { probs = append(probs, fmt.Sprintf(f, a...)) }
	comps := map[string]map[string]any{}
	refs := map[string]bool{}
	for _, list := range []string{"components", "services"} {
		for _, x := range asSlice(doc[list]) {
			m := x.(map[string]any)
			r, _ := m["bom-ref"].(string)
			if refs[r] {
				bad("duplicate bom-ref %s", r)
			}
			refs[r] = true
			comps[r] = m
		}
	}
	// Every reference resolves; no deprecated field appears anywhere.
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch x := v.(type) {
		case map[string]any:
			for k, vv := range x {
				if slices.Contains(deprecated17, k) {
					bad("deprecated 1.7 field %q", k)
				}
				if s, ok := vv.(string); ok && k == "ref" && !refs[s] {
					bad("dangling ref %s", s)
				}
				walk(vv, k)
			}
		case []any:
			for _, vv := range x {
				if s, ok := vv.(string); ok && key == "dependsOn" && !refs[s] {
					bad("dangling dependsOn %s", s)
				}
				walk(vv, key)
			}
		}
	}
	walk(doc, "")

	// Fingerprint separation: certificate component hash = SHA-256(full DER);
	// key fingerprint = SHA-256(SPKI); neither appears as the other or as a bom-ref.
	certHashes, keyFPs := map[string]bool{}, map[string]bool{}
	for _, c := range e.Certificates {
		comp := comps[bomRef(c.ID)]
		if comp == nil {
			bad("certificate %s not projected", c.ID)
			continue
		}
		sum := sha256.Sum256(c.DER)
		want := hex.EncodeToString(sum[:])
		certHashes[want] = true
		hs := asSlice(comp["hashes"])
		if len(hs) != 1 || hs[0].(map[string]any)["content"] != want || hs[0].(map[string]any)["alg"] != "SHA-256" {
			bad("certificate %s hashes %v != SHA-256(DER) %s", c.ID, hs, want)
		}
		cp := comp["cryptoProperties"].(map[string]any)["certificateProperties"].(map[string]any)
		if _, has := cp["fingerprint"]; has {
			bad("certificate %s has the ambiguous certificateProperties.fingerprint", c.ID)
		}
		x, err := x509.ParseCertificate(c.DER)
		if err != nil {
			bad("certificate %s: %v", c.ID, err)
			continue
		}
		spki := sha256.Sum256(x.RawSubjectPublicKeyInfo)
		keyComp := comps[bomRef(ev.KeyID(x.RawSubjectPublicKeyInfo))]
		if keyComp == nil {
			bad("key of %s not projected", c.ID)
			continue
		}
		rm := keyComp["cryptoProperties"].(map[string]any)["relatedCryptoMaterialProperties"].(map[string]any)
		fp := rm["fingerprint"].(map[string]any)
		if fp["content"] != hex.EncodeToString(spki[:]) {
			bad("key fingerprint %v != SHA-256(SPKI)", fp["content"])
		}
		keyFPs[hex.EncodeToString(spki[:])] = true
	}
	for fp := range keyFPs {
		if certHashes[fp] {
			bad("a key fingerprint equals a certificate hash")
		}
	}
	for r := range refs {
		if certHashes[strings.TrimPrefix(r, "bom:")] || keyFPs[strings.TrimPrefix(r, "bom:")] {
			bad("bom-ref %s is a bare fingerprint", r)
		}
		if !strings.HasPrefix(r, "bom:") {
			bad("bom-ref %s is not namespaced", r)
		}
	}

	// tlsGroups lists exactly the groups observed as negotiated; protocol
	// components exist only for observed handshakes.
	var negotiated, listed []string
	observed := 0
	for _, o := range e.Observations {
		if o.Protocol == ev.ProtocolTLS && o.State == ev.StateObserved {
			observed++
			if g := o.TLS.Negotiated.Group; g != nil {
				negotiated = append(negotiated, g.Name)
			}
		} else if comps[bomRef(o.ID)] != nil {
			bad("observation %s in state %s was projected", o.ID, o.State)
		}
	}
	protocols := 0
	for _, c := range comps {
		cp, _ := c["cryptoProperties"].(map[string]any)
		if cp == nil || cp["assetType"] != "protocol" {
			continue
		}
		protocols++
		for _, s := range asSlice(cp["protocolProperties"].(map[string]any)["cipherSuites"]) {
			listed = append(listed, asStrings(s.(map[string]any)["tlsGroups"])...)
		}
	}
	if protocols != observed {
		bad("%d protocol components for %d observed handshakes", protocols, observed)
	}
	slices.Sort(negotiated)
	slices.Sort(listed)
	if !slices.Equal(slices.Compact(negotiated), slices.Compact(listed)) {
		bad("tlsGroups %v != negotiated groups %v", listed, negotiated)
	}
	if _, has := doc["vulnerabilities"]; has {
		bad("findings must not be projected into the CBOM")
	}
	return probs
}

func component(t *testing.T, doc map[string]any, ref string) map[string]any {
	t.Helper()
	for _, x := range asSlice(doc["components"]) {
		if m := x.(map[string]any); m["bom-ref"] == ref {
			return m
		}
	}
	t.Fatalf("component %s not found", ref)
	return nil
}

func prop(m map[string]any, name string) string {
	for _, p := range asSlice(m["properties"]) {
		if pm := p.(map[string]any); pm["name"] == name {
			return pm["value"].(string)
		}
	}
	return ""
}

func TestCycloneDX17Proof(t *testing.T) {
	e := loadEvidence(t, fixtureEvidence)
	out := encodeCBOM(t, projectCBOM(e))
	if *update {
		writeFile(t, fixtureCBOM, out)
	}
	t.Run("deterministic and matches golden", func(t *testing.T) {
		if again := encodeCBOM(t, projectCBOM(loadEvidence(t, fixtureEvidence))); !bytes.Equal(out, again) {
			t.Fatal("projection is not deterministic")
		}
		if !bytes.Equal(out, readFixture(t, fixtureCBOM)) {
			t.Fatal("projection differs from the committed golden; rerun with -update and review")
		}
	})
	schema := pinnedCDXSchema(t)
	t.Run("valid against pinned CycloneDX 1.7.2 schema", func(t *testing.T) {
		if err := schemaValidate(t, schema, out); err != nil {
			t.Fatal(err)
		}
	})
	var doc map[string]any
	mustT(t, json.Unmarshal(out, &doc))
	t.Run("semantic checks", func(t *testing.T) {
		if doc["specVersion"] != "1.7" {
			t.Errorf("specVersion %v", doc["specVersion"])
		}
		for _, p := range cbomProblems(doc, e) {
			t.Error(p)
		}
	})
	t.Run("P-256 CA key is identified with a registry curve", func(t *testing.T) {
		var inter ev.Certificate
		for _, c := range e.Certificates {
			if strings.Contains(c.Subject, "Intermediate") {
				inter = c
			}
		}
		key := component(t, doc, bomRef(inter.KeyID))
		ref := key["cryptoProperties"].(map[string]any)["relatedCryptoMaterialProperties"].(map[string]any)["relatedCryptographicAssets"].([]any)[0].(map[string]any)["ref"].(string)
		ap := component(t, doc, ref)["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
		if ap["algorithmFamily"] != "ECDSA" || ap["ellipticCurve"] != "nist/P-256" {
			t.Errorf("intermediate key algorithm %v", ap)
		}
	})
	t.Run("hybrid group keeps IANA identity and components", func(t *testing.T) {
		h := component(t, doc, bomRef("alg:kex:x25519mlkem768"))
		ap := h["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
		if ap["primitive"] != "combiner" || h["name"] != "X25519MLKEM768" {
			t.Errorf("hybrid component %v", h)
		}
		if prop(h, "ttp:iana:tls-supported-group:code") != "0x11EC" || prop(h, "ttp:iana:tls-supported-group:name") != "X25519MLKEM768" {
			t.Errorf("hybrid IANA properties missing: %v", h["properties"])
		}
		var on []string
		for _, d := range asSlice(doc["dependencies"]) {
			if dm := d.(map[string]any); dm["ref"] == bomRef("alg:kex:x25519mlkem768") {
				on = asStrings(dm["dependsOn"])
			}
		}
		if !slices.Equal(on, []string{bomRef("alg:kem:ml-kem-768"), bomRef("alg:kex:x25519")}) {
			t.Errorf("hybrid dependencies %v", on)
		}
		mk := component(t, doc, bomRef("alg:kem:ml-kem-768"))["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
		if mk["algorithmFamily"] != "ML-KEM" || mk["parameterSetIdentifier"] != "768" {
			t.Errorf("ML-KEM component %v", mk)
		}
	})

	// Negative controls: each injected defect is caught by the schema or by
	// the semantic checks.
	reparse := func(mut func(m map[string]any)) (map[string]any, []byte) {
		var m map[string]any
		mustT(t, json.Unmarshal(out, &m))
		mut(m)
		b, err := json.Marshal(m)
		mustT(t, err)
		return m, b
	}
	t.Run("negative control: unregistered curve fails schema", func(t *testing.T) {
		_, b := reparse(func(m map[string]any) {
			component(t, m, bomRef("alg:ec:p-256"))["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["ellipticCurve"] = "P256"
		})
		if schemaValidate(t, schema, b) == nil {
			t.Fatal("schema accepted ellipticCurve \"P256\"")
		}
	})
	for name, mut := range map[string]func(m map[string]any){
		"certificate fingerprint": func(m map[string]any) {
			c := component(t, m, bomRef(e.Certificates[0].ID))
			c["cryptoProperties"].(map[string]any)["certificateProperties"].(map[string]any)["fingerprint"] = map[string]any{"alg": "SHA-256", "content": strings.Repeat("0", 64)}
		},
		"dangling ref": func(m map[string]any) {
			asSlice(m["dependencies"])[0].(map[string]any)["dependsOn"] = []any{"bom:missing"}
		},
		"deprecated curve field": func(m map[string]any) {
			component(t, m, bomRef("alg:ec:p-256"))["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["curve"] = "secp256r1"
		},
		"offered-only group in tlsGroups": func(m map[string]any) {
			for _, x := range asSlice(m["components"]) {
				if cp, _ := x.(map[string]any)["cryptoProperties"].(map[string]any); cp != nil && cp["assetType"] == "protocol" {
					s := asSlice(cp["protocolProperties"].(map[string]any)["cipherSuites"])[0].(map[string]any)
					s["tlsGroups"] = []any{"X25519MLKEM768", "x25519"}
				}
			}
		},
		"certificate hash replaced by SPKI hash": func(m map[string]any) {
			c := component(t, m, bomRef(e.Certificates[0].ID))
			asSlice(c["hashes"])[0].(map[string]any)["content"] = strings.TrimPrefix(e.Certificates[0].KeyID, ev.PrefixKey)
		},
	} {
		t.Run("negative control: "+name, func(t *testing.T) {
			m, _ := reparse(mut)
			if len(cbomProblems(m, e)) == 0 {
				t.Fatal("semantic checks did not detect the defect")
			}
		})
	}
}
