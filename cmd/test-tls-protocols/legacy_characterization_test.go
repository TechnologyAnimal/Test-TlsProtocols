package main

// Characterization tests for the legacy CLI (PR-1).
//
// These tests pin the CURRENT behaviour of the legacy engine at the verified
// base (6d94d9a), including behaviour that Phase 0 confirmed to be wrong. Each
// known-wrong expectation is tagged with its defect ID (docs/phase0/ASSESSMENT.md
// §5). They exist so that the replacement engine and legacy adapter (ADR-001,
// ADR-008, PR-9) change behaviour only deliberately: when PR-9 fixes a defect,
// the corresponding expectation here is updated in the same change and the
// migration note references the defect ID.
//
// All fixtures are loopback servers in this process. No external hosts and no
// DNS queries are used, except the reverse lookup of 127.0.0.1 that the legacy
// engine itself performs (D-03); its result is normalized in goldens.
//
// Regenerate goldens: go test ./cmd/test-tls-protocols -run TestLegacy -update

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

const reexecEnv = "TTP_LEGACY_MAIN_ARGS"

// TestMain re-executes the test binary as the real CLI when reexecEnv is set,
// so the legacy main() (which calls os.Exit) can be exercised without
// modifying production code.
func TestMain(m *testing.M) {
	if raw, ok := os.LookupEnv(reexecEnv); ok {
		var args []string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			fmt.Fprintln(os.Stderr, "bad", reexecEnv, err)
			os.Exit(99)
		}
		os.Args = append([]string{"test-tls-protocols"}, args...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type cliResult struct {
	stdout, stderr string
	code           int
}

func runCLI(t *testing.T, args ...string) cliResult {
	t.Helper()
	if runtime.GOOS == "windows" {
		// Certificate-verification error text comes from the platform verifier
		// and reverse-DNS behaviour differs; goldens are pinned on Linux/macOS.
		t.Skip("legacy characterization goldens are pinned on Linux and macOS only")
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), reexecEnv+"="+string(raw))
	cmd.Dir = t.TempDir() // -export-cert writes to the working directory
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running CLI: %v", err)
	}
	return cliResult{o.String(), e.String(), code}
}

func selfSignedCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsServer starts a loopback TLS server and returns its port and a counter of
// accepted TCP connections.
func tlsServer(t *testing.T, cn string, minV, maxV uint16) (int, *atomic.Int64) {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t, cn)}, MinVersion: minV, MaxVersion: maxV}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				tc := tls.Server(c, cfg)
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				_ = tc.Handshake()
				_ = tc.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &accepted
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// normalize replaces run-specific values so goldens are stable across hosts.
func normalize(s string, ports ...int) string {
	for _, p := range ports {
		s = strings.ReplaceAll(s, strconv.Itoa(p), "<PORT>")
	}
	// D-03: the legacy engine reverse-resolves IP input and reports (and dials)
	// the PTR name. Normalize whatever this host's PTR(127.0.0.1) is.
	if names, err := net.LookupAddr("127.0.0.1"); err == nil && len(names) > 0 {
		ptr := strings.TrimSuffix(names[0], ".")
		s = strings.ReplaceAll(s, ptr, "<PTR-127.0.0.1>")
	}
	return s
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "legacy", name+".golden")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading golden (run with -update to create): %v", err)
	}
	if string(want) != got {
		t.Errorf("output differs from %s\n--- want\n%s\n--- got\n%s", path, want, got)
	}
}

// TestLegacyGoldenFormats pins the text/JSON/CSV output shape for a TLS 1.2-only
// server probed for Tls12 and Tls13 with certificate validation disabled.
func TestLegacyGoldenFormats(t *testing.T) {
	port, _ := tlsServer(t, "golden", tls.VersionTLS12, tls.VersionTLS12)
	base := []string{"-server", "127.0.0.1", "-port", strconv.Itoa(port), "-protocol", "Tls12,Tls13", "-ignore-cert"}
	for _, format := range []string{"text", "json", "csv"} {
		t.Run(format, func(t *testing.T) {
			r := runCLI(t, append(base, "-format", format, "-include-errors")...)
			if r.code != 0 {
				t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
			}
			golden(t, "tls12-only-"+format, normalize(r.stdout, port))
		})
	}
}

// TestLegacyJSONShapeDependsOnCount pins D-12: one result is a JSON object,
// several results are a JSON array.
func TestLegacyJSONShapeDependsOnCount(t *testing.T) {
	port, _ := tlsServer(t, "shape", tls.VersionTLS12, tls.VersionTLS13)
	one := runCLI(t, "-server", "127.0.0.1", "-port", strconv.Itoa(port), "-protocol", "Tls13", "-ignore-cert", "-format", "json")
	two := runCLI(t, "-server", "127.0.0.1", "-port", fmt.Sprintf("%d,%d", port, port), "-protocol", "Tls13", "-ignore-cert", "-format", "json")
	if !strings.HasPrefix(strings.TrimSpace(one.stdout), "{") {
		t.Errorf("D-12 changed: single result no longer an object: %q", one.stdout)
	}
	if !strings.HasPrefix(strings.TrimSpace(two.stdout), "[") {
		t.Errorf("D-12 changed: multiple results no longer an array: %q", two.stdout)
	}
	golden(t, "json-two-results", normalize(two.stdout, port))
}

// TestLegacyTrustFailureLooksLikeUnsupported pins D-07: in default (validating)
// mode an untrusted certificate makes every protocol report false.
func TestLegacyTrustFailureLooksLikeUnsupported(t *testing.T) {
	port, _ := tlsServer(t, "untrusted", tls.VersionTLS12, tls.VersionTLS13)
	r := runCLI(t, "-server", "127.0.0.1", "-port", strconv.Itoa(port), "-protocol", "Tls12,Tls13", "-format", "json", "-include-errors")
	golden(t, "untrusted-default-validation", normalize(r.stdout, port))
}

// TestLegacyUnreachableIsFalse pins D-06: a closed port reports false rather
// than unknown (the original PowerShell tool reports 'unknown').
func TestLegacyUnreachableIsFalse(t *testing.T) {
	port := closedPort(t)
	r := runCLI(t, "-server", "127.0.0.1", "-port", strconv.Itoa(port), "-protocol", "Tls12", "-format", "json", "-include-errors")
	golden(t, "closed-port", normalize(r.stdout, port))
}

// TestLegacyListProtocols pins D-08: Ssl3 is advertised although Go cannot offer it.
func TestLegacyListProtocols(t *testing.T) {
	r := runCLI(t, "-list-protocols")
	if r.code != 0 {
		t.Fatalf("exit %d", r.code)
	}
	golden(t, "list-protocols", r.stdout)
}

// TestLegacySSL3ClientIncapable pins D-08: the SSL 3.0 "failure" is a client-side
// limitation reported as a protocol result.
func TestLegacySSL3ClientIncapable(t *testing.T) {
	port, _ := tlsServer(t, "ssl3", tls.VersionTLS12, tls.VersionTLS13)
	r := runCLI(t, "-server", "127.0.0.1", "-port", strconv.Itoa(port), "-protocol", "Ssl3", "-ignore-cert", "-format", "json", "-include-errors")
	if !strings.Contains(r.stdout, `"Ssl3": false`) || !strings.Contains(r.stdout, "no supported versions satisfy MinVersion and MaxVersion") {
		t.Errorf("D-08 changed: %s", r.stdout)
	}
}

// TestLegacyExitCodes pins the legacy exit-code behaviour, including D-01 and D-11.
func TestLegacyExitCodes(t *testing.T) {
	trusted, _ := tlsServer(t, "fips", tls.VersionTLS12, tls.VersionTLS12)
	untrusted, _ := tlsServer(t, "fips-untrusted", tls.VersionTLS12, tls.VersionTLS13)
	cases := []struct {
		name   string
		args   []string
		want   int
		defect string
	}{
		{"fips gate with closed port passes", []string{"-server", "127.0.0.1", "-port", strconv.Itoa(closedPort(t)), "-fips"}, 0, "D-01"},
		{"fips gate with untrusted cert passes", []string{"-server", "127.0.0.1", "-port", strconv.Itoa(untrusted), "-fips"}, 0, "D-01"},
		{"fips gate with approved suite passes", []string{"-server", "127.0.0.1", "-port", strconv.Itoa(trusted), "-protocol", "Tls12", "-ignore-cert", "-fips"}, 0, ""},
		// An empty DNS label is rejected locally by the resolver: no query is sent.
		{"name resolution failure exits 0", []string{"-server", "invalid..name"}, 0, "D-11"},
		{"unknown flag exits 2 (same as FIPS failure)", []string{"-version"}, 2, "D-11"},
		{"timeout out of range", []string{"-server", "127.0.0.1", "-timeout", "9"}, 1, ""},
		{"unknown protocol", []string{"-server", "127.0.0.1", "-protocol", "Bogus"}, 1, ""},
		{"missing server", nil, 1, ""},
		{"bad port", []string{"-server", "127.0.0.1", "-port", "0"}, 1, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runCLI(t, c.args...)
			if r.code != c.want {
				t.Errorf("%s: exit %d, want %d (stderr %q)", c.defect, r.code, c.want, r.stderr)
			}
		})
	}
}

// TestLegacyHiddenSecondHandshake pins D-05: details come from an extra
// connection; a scan of 2 protocols opens 1 precheck + 2 probes + 1 detail.
func TestLegacyHiddenSecondHandshake(t *testing.T) {
	port, accepted := tlsServer(t, "count", tls.VersionTLS12, tls.VersionTLS13)
	r := runCLI(t, "-server", "127.0.0.1", "-port", strconv.Itoa(port), "-protocol", "Tls12,Tls13", "-ignore-cert")
	if r.code != 0 {
		t.Fatalf("exit %d", r.code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for accepted.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := accepted.Load(); got != 4 {
		t.Errorf("D-05 changed: %d TCP connections for 2 protocol probes, want 4", got)
	}
}

// TestLegacyTerminalInjection pins D-13: control characters from the peer
// certificate reach text output unescaped.
func TestLegacyTerminalInjection(t *testing.T) {
	port, _ := tlsServer(t, "evil\x1b[2Jcn", tls.VersionTLS12, tls.VersionTLS13)
	r := runCLI(t, "-server", "127.0.0.1", "-port", strconv.Itoa(port), "-protocol", "Tls13", "-ignore-cert", "-include-cert")
	if !strings.Contains(r.stdout, "\x1b[2J") {
		t.Errorf("D-13 changed: raw escape no longer present: %q", r.stdout)
	}
}

// TestLegacyCSVPortNotValidated pins D-14: CSV ports outside 1-65535 are accepted.
func TestLegacyCSVPortNotValidated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.csv")
	if err := os.WriteFile(path, []byte("Server,Port\n127.0.0.1,70000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, "-input-file", path, "-protocol", "Tls12", "-format", "csv", "-include-errors")
	if r.code != 0 || !strings.Contains(r.stdout, ",70000,false,Could not connect") {
		t.Errorf("D-14 changed: exit %d, out %q", r.code, r.stdout)
	}
}

// TestLegacyServerURLPortNotValidated pins D-23 (found by FuzzParseServer): a
// port embedded in -server is not range-checked, silently overrides -port, and
// the unreachable result is reported as false with exit code 0.
func TestLegacyServerURLPortNotValidated(t *testing.T) {
	if host, port := parseServer(":70000"); host != "" || port != 70000 {
		t.Errorf("D-23 changed: parseServer(\":70000\") = %q, %d", host, port)
	}
	r := runCLI(t, "-server", "127.0.0.1:70000", "-port", "443", "-protocol", "Tls12", "-format", "csv", "-include-errors")
	if r.code != 0 || !strings.Contains(r.stdout, ",70000,false,Could not connect") {
		t.Errorf("D-23 changed: exit %d, out %q", r.code, r.stdout)
	}
}
