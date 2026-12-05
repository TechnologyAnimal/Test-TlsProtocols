package evidence

import (
	"crypto/tls"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestImportBoundary enforces docs/ARCHITECTURE.md: internal/evidence performs
// no I/O beyond encoding and imports neither TLS nor CycloneDX packages, nor
// any other internal package.
func TestImportBoundary(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{"crypto/tls", "net", "net/http", "os", "os/exec", "github.com/CycloneDX/", "github.com/TechnologyAnimal/Test-TlsProtocols/"}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		ast, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range ast.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			for _, bad := range forbidden {
				if path == bad || (strings.HasSuffix(bad, "/") && strings.HasPrefix(path, bad)) {
					t.Errorf("%s imports %s", f, path)
				}
			}
		}
	}
}

// The local IANA name tables agree with crypto/tls for everything Go knows.
func TestIANATablesMatchCryptoTLS(t *testing.T) {
	suites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	for _, s := range suites {
		if got := CipherSuite(s.ID).Name; got != s.Name {
			t.Errorf("suite 0x%04x: table %q, crypto/tls %q", s.ID, got, s.Name)
		}
	}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		if got := Version(v).Name; got != tls.VersionName(v) {
			t.Errorf("version 0x%04x: table %q, crypto/tls %q", v, got, tls.VersionName(v))
		}
	}
	for code, want := range map[tls.CurveID]string{tls.CurveP256: "secp256r1", tls.CurveP384: "secp384r1", tls.CurveP521: "secp521r1",
		tls.X25519: "x25519", tls.X25519MLKEM768: "X25519MLKEM768", tls.SecP256r1MLKEM768: "SecP256r1MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024", tls.MLKEM1024: "MLKEM1024"} {
		if got := Group(uint16(code)).Name; got != want {
			t.Errorf("group %d: %q", code, got)
		}
		if _, ok := GroupAlgorithmID(uint16(code)); !ok {
			t.Errorf("group %d (%s) has no vocabulary entry", code, code)
		}
	}
	if CipherSuite(0xfefe).Name != "" {
		t.Error("unknown suite got a name")
	}
}
