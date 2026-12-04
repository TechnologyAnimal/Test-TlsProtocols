package probe

import (
	"io"
	"testing"
)

func errEOF() error { return io.EOF }

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]Target{
		"example.com":           {Host: "example.com", Port: 443},
		"example.com:8443":      {Host: "example.com", Port: 8443},
		"192.0.2.1":             {Host: "192.0.2.1", Port: 443},
		"192.0.2.1:65535":       {Host: "192.0.2.1", Port: 65535},
		"2001:db8::1":           {Host: "2001:db8::1", Port: 443},
		"[2001:db8::1]":         {Host: "2001:db8::1", Port: 443},
		"[2001:db8::1]:1":       {Host: "2001:db8::1", Port: 1},
		"  host.example.  ":     {Host: "host.example.", Port: 443},
		"xn--bcher-kva.example": {Host: "xn--bcher-kva.example", Port: 443},
	} {
		got, err := ParseTarget(in, 443)
		if err != nil || got.Host != want.Host || got.Port != want.Port {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "host:0", "host:65536", "host:70000", // D-14, D-23: ports are range-checked
		"host:+443", "host:-1", "host: 443", "host:", "host:0x1bb", "host:123456",
		"https://example.com", "example.com/path", "user@example.com",
		"2001:db8::1:443x", "[192.0.2.1]:443", "[example.com]:443", "[2001:db8::1",
		"fe80::1%eth0", "[fe80::1%eth0]:443",
		"-lead.example", "a..b", "exa mple.com",
	} {
		if got, err := ParseTarget(in, 443); err == nil {
			t.Errorf("ParseTarget(%q) accepted: %+v", in, got)
		}
	}
	if _, err := ParseTarget("host", 0); err == nil {
		t.Error("default port 0 accepted")
	}
}

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"example.com:443", "[::1]:1", "::1", "127.0.0.1:70000", "a:b:c", "[", "]:"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tg, err := ParseTarget(s, 443)
		if err != nil {
			return
		}
		if tg.Port < 1 || tg.Port > 65535 {
			t.Fatalf("ParseTarget(%q) port %d out of range", s, tg.Port)
		}
		p, err := tg.normalize()
		if err != nil {
			t.Fatalf("ParseTarget(%q) returned a target that does not normalize: %v", s, err)
		}
		if p.kind == "ip_address" && p.sni != "" {
			t.Fatalf("IP target %q got SNI %q", s, p.sni)
		}
	})
}
