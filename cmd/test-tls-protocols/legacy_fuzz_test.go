package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fuzz targets for legacy input parsing (PR-1). Seeds run as ordinary tests in
// CI; bounded fuzzing runs via `make fuzz`. Properties asserted here hold for
// the current code; properties that the current code violates are documented
// defects (D-14, D-23) and are deliberately not asserted.

func FuzzParseServer(f *testing.F) {
	for _, s := range []string{"github.com", "https://h.test:900/p", "h.test:900/p", "::1", "[::1]:8443", "10.0.0.1", "", "://", "http://[::1", "a b:99999"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		host, port := parseServer(in)
		if port < 0 {
			// url.Port returns digits only, so a negative port would be a new
			// defect. Ports above 65535 ARE returned (D-23, found by this fuzz
			// target; seed in testdata/fuzz) and are deliberately not asserted.
			t.Fatalf("parseServer(%q) negative port: %d", in, port)
		}
		if strings.ContainsAny(host, "/") {
			t.Fatalf("parseServer(%q) host contains '/': %q", in, host)
		}
	})
}

func FuzzParsePorts(f *testing.F) {
	for _, s := range []string{"443", "443,8443", " 1 , 65535 ", "0", "65536", "-1", "", ",", "abc"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		ports, err := parsePorts(in)
		if err != nil {
			return
		}
		for _, p := range ports {
			if p < 1 || p > 65535 {
				t.Fatalf("parsePorts(%q) accepted out-of-range port %d", in, p)
			}
		}
	})
}

func FuzzParseInputFile(f *testing.F) {
	for _, s := range []string{
		"Server,Port\nh.test,443\n",
		"\xEF\xBB\xBFserver,port\nh.test,\n",
		"Port\n443\n",
		"Server\n\n",
		"Server,Port\nh.test,notaport\n",
		"Server,Port\n\"h.test\nx\",443\n",
	} {
		f.Add([]byte(s))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		path := filepath.Join(dir, "in.csv")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		targets, err := parseInputFile(path)
		if err != nil {
			return
		}
		for _, tg := range targets {
			if strings.TrimSpace(tg.Server) == "" {
				t.Fatalf("empty server accepted from %q", data)
			}
			if len(tg.Ports) != 1 {
				t.Fatalf("expected exactly one port per row, got %v", tg.Ports)
			}
			// Port range is NOT validated by the legacy parser (D-14); not asserted.
		}
	})
}
