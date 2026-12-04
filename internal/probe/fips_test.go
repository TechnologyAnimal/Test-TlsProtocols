package probe

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// TestRealFIPSMode re-runs itself in a child process with GODEBUG=fips140=on,
// so the runtime mode detection and the FIPS restrictions are exercised for
// real, not only through the test seam (D-02). It always runs; it does not
// skip.
func TestRealFIPSMode(t *testing.T) {
	if os.Getenv("PROBE_FIPS_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRealFIPSMode$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "PROBE_FIPS_CHILD=1", "GODEBUG=fips140=on")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestRealFIPSMode") {
			t.Fatalf("FIPS child failed: %v\n%s", err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "FIPS module") {
				t.Log(strings.TrimSpace(line))
			}
		}
		return
	}
	if !fips140.Enabled() {
		t.Fatal("child is not in FIPS 140-3 mode")
	}
	srv := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10})
	e := probe(t, context.Background(), []Target{{Host: "127.0.0.1", Port: srv.port}},
		Options{Profiles: []string{ProfileTLS10, ProfileTLS11, ProfileTLS12, ProfileTLS13}})
	if m := e.Run.Scanner.CryptoMode; m.FIPS140 != evidence.FIPS140On || m.ModuleVersion == "" {
		t.Errorf("crypto mode %+v", m)
	}
	for _, p := range []string{ProfileTLS10, ProfileTLS11} {
		wantState(t, one(t, e, p), evidence.StateUnsupportedByScanner, "fips_mode_excluded")
	}
	for _, p := range []string{ProfileTLS12, ProfileTLS13} {
		wantState(t, one(t, e, p), evidence.StateObserved)
	}
	if got := srv.accepts.Load(); got != 2 {
		t.Errorf("%d connections, want 2", got)
	}
	t.Logf("FIPS module %q; tls13 group %+v", e.Run.Scanner.CryptoMode.ModuleVersion, one(t, e, ProfileTLS13).TLS.Negotiated.Group)
}
