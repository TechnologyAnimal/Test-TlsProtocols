package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Every test here uses loopback listeners, a fake resolver or a fake dialer.
// None contacts another host.

func TestObservedHandshakeRecordsWhatWasNegotiated(t *testing.T) {
	srv := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	res := &fakeResolver{addrs: map[string][]netip.Addr{"svc.test": {loopback}}}
	e := probe(t, context.Background(), []Target{{Host: "SVC.test.", Port: srv.port}},
		Options{Profiles: []string{ProfileDefault, ProfileTLS12, ProfileTLS13}, Resolver: res})

	if e.Run.Completeness != evidence.CompletenessComplete || len(e.Run.Truncations) != 0 {
		t.Errorf("completeness %s, truncations %v", e.Run.Completeness, e.Run.Truncations)
	}
	if len(e.Targets) != 1 || e.Targets[0].Name != "svc.test" || e.Targets[0].Inputs[0] != "SVC.test." {
		t.Errorf("target %+v", e.Targets)
	}
	// One resolution, recorded.
	if res.callCount() != 1 {
		t.Errorf("resolver called %d times, want 1", res.callCount())
	}
	var dns []evidence.Observation
	for _, o := range e.Observations {
		if o.Protocol == evidence.ProtocolDNS {
			dns = append(dns, o)
		}
	}
	if len(dns) != 1 || dns[0].State != evidence.StateObserved || !slices.Equal(dns[0].DNS.Addresses, []string{"127.0.0.1"}) {
		t.Errorf("dns observations %+v", dns)
	}
	if len(e.Relationships) != 1 || e.Relationships[0].Type != evidence.RelResolvesTo {
		t.Errorf("relationships %+v", e.Relationships)
	}

	tls13 := one(t, e, ProfileTLS13)
	wantState(t, tls13, evidence.StateObserved)
	n := tls13.TLS.Negotiated
	if n.Version.Code != tls.VersionTLS13 || n.CipherSuite.Code == 0 || n.Resumed {
		t.Errorf("tls13 negotiated %+v", n)
	}
	if n.Group == nil || n.Group.Code != uint16(tls.X25519MLKEM768) {
		t.Errorf("tls13 group %+v, want X25519MLKEM768 (both sides are Go defaults)", n.Group)
	}
	if len(n.PeerCertificates) != 1 || len(e.Certificates) != 1 || n.PeerCertificates[0] != e.Certificates[0].ID {
		t.Errorf("presented chain %v, certificates %d", n.PeerCertificates, len(e.Certificates))
	}
	if tls13.TLS.Requested.ServerName != "svc.test" || tls13.TLS.Effective == nil || tls13.TLS.Effective.Versions[0].Code != tls.VersionTLS13 {
		t.Errorf("tls13 requested %+v effective %+v", tls13.TLS.Requested, tls13.TLS.Effective)
	}
	if !slices.Contains(tls13.Limitations, "tls.peer_signature_scheme_unobservable") {
		t.Errorf("observed attempt lacks the signature-scheme limitation: %v", tls13.Limitations)
	}
	if _, ok := evidence.KnownAlgorithm("alg:kex:x25519mlkem768"); ok {
		found := false
		for _, a := range e.Algorithms {
			found = found || a.ID == "alg:kex:x25519mlkem768"
		}
		if !found {
			t.Error("negotiated group algorithm not recorded")
		}
	}

	if v := one(t, e, ProfileTLS12).TLS.Negotiated.Version.Code; v != tls.VersionTLS12 {
		t.Errorf("tls12 negotiated version %#x", v)
	}
	def := one(t, e, ProfileDefault)
	if def.TLS.Effective != nil || def.TLS.Requested.Versions != nil {
		t.Errorf("default profile should not claim a known effective offer: %+v", def.TLS)
	}
	for _, sni := range srv.serverNames() {
		if sni != "svc.test" {
			t.Errorf("server saw SNI %q, want svc.test", sni)
		}
	}
	lims := map[string]bool{}
	for _, l := range e.Run.Limitations {
		lims[l.Code] = true
	}
	if !lims["tls.peer_signature_scheme_unobservable"] || !lims["tls.effective_offer_partial"] {
		t.Errorf("run limitations %v", e.Run.Limitations)
	}
	if e.Run.ConfigDigest == "" || e.Run.Scanner.CryptoMode.FIPS140 != evidence.FIPS140Off {
		t.Errorf("run %+v", e.Run)
	}
}

// D-05: each attempt is exactly one connection; offers the scanner cannot make
// open none.
func TestOneConnectionPerAttempt(t *testing.T) {
	srv := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10})
	profiles := []string{ProfileDefault, ProfileSSL30, ProfileTLS10, ProfileTLS11, ProfileTLS12, ProfileTLS13}
	e := probe(t, context.Background(), []Target{{Host: "127.0.0.1", Port: srv.port}}, Options{Profiles: profiles})
	if got := srv.accepts.Load(); got != 5 {
		t.Errorf("%d connections for 5 attempts that can be made (ssl30 cannot): %s", got, dump(e))
	}
	wantState(t, one(t, e, ProfileSSL30), evidence.StateUnsupportedByScanner, "scanner_unsupported")
	for _, p := range []string{ProfileTLS10, ProfileTLS11} {
		o := one(t, e, p)
		wantState(t, o, evidence.StateObserved)
		if o.TLS.Negotiated.Version.Code != profileVersion[p] {
			t.Errorf("%s negotiated %#x", p, o.TLS.Negotiated.Version.Code)
		}
	}
}

// D-03: an IP target is dialed as given. It is never resolved, forward or
// reverse, and no SNI is invented for it.
func TestNoReverseDNSAndExplicitSNI(t *testing.T) {
	srv := tlsServer(t, &tls.Config{})
	e := probe(t, context.Background(), []Target{
		{Host: "127.0.0.1", Port: srv.port},
		{Host: "127.0.0.1", Port: srv.port, ServerName: "a.test"},
		{Host: "127.0.0.1", Port: srv.port, ServerName: "B.test"},
	}, Options{Profiles: []string{ProfileTLS13}}) // failResolver: any lookup fails the test
	snis := srv.serverNames()
	slices.Sort(snis)
	if !slices.Equal(snis, []string{"", "a.test", "b.test"}) {
		t.Errorf("server saw SNIs %q", snis)
	}
	obs := tlsObs(e, ProfileTLS13)
	if len(obs) != 3 {
		t.Fatalf("%d observations, want 3", len(obs))
	}
	seqs := map[int]string{}
	for _, o := range obs {
		wantState(t, o, evidence.StateObserved)
		seqs[o.Sequence] = o.TLS.Requested.ServerName
	}
	if seqs[0] != "" || seqs[1] != "a.test" || seqs[2] != "b.test" {
		t.Errorf("sequence → SNI %v", seqs)
	}
	if len(e.Targets) != 1 || e.Targets[0].Kind != evidence.TargetIPAddress {
		t.Errorf("targets %+v", e.Targets)
	}
}

func TestRejectionIsSpecificToTheOffer(t *testing.T) {
	t.Run("tls13-only server", func(t *testing.T) {
		srv := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13})
		e := probe(t, context.Background(), []Target{{Host: "127.0.0.1", Port: srv.port}}, Options{Profiles: []string{ProfileDefault, ProfileTLS12}})
		wantState(t, one(t, e, ProfileTLS12), evidence.StateRejected, "tls_alert")
		wantState(t, one(t, e, ProfileDefault), evidence.StateObserved) // same server, another offer
	})
	t.Run("tls12-only server", func(t *testing.T) {
		srv := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
		e := probe(t, context.Background(), []Target{{Host: "127.0.0.1", Port: srv.port}}, Options{Profiles: []string{ProfileTLS12, ProfileTLS13}})
		wantState(t, one(t, e, ProfileTLS13), evidence.StateRejected, "tls_alert")
		wantState(t, one(t, e, ProfileTLS12), evidence.StateObserved)
	})
	t.Run("generic handshake_failure is inconclusive", func(t *testing.T) {
		// TLS 1.2 with only an RSA key-exchange suite, which the Go client no
		// longer offers by default: the server can only send handshake_failure.
		srv := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
			Certificates: []tls.Certificate{selfSigned(t, true)}})
		e := probe(t, context.Background(), []Target{{Host: "127.0.0.1", Port: srv.port}}, Options{Profiles: []string{ProfileTLS12}})
		o := one(t, e, ProfileTLS12)
		wantState(t, o, evidence.StateInconclusive, "tls_alert")
		if o.Reason.Detail != "handshake failure" {
			t.Errorf("detail %q", o.Reason.Detail)
		}
	})
}

func TestUnreachableAndInconclusive(t *testing.T) {
	ip := func(port int) []Target { return []Target{{Host: "127.0.0.1", Port: port}} }
	tls13 := []string{ProfileTLS13}

	t.Run("refused", func(t *testing.T) {
		e := probe(t, context.Background(), ip(closedPort(t)), Options{Profiles: tls13, ConnectTimeout: 10 * time.Second})
		wantState(t, one(t, e, ProfileTLS13), evidence.StateUnreachable, "connect_refused")
	})
	t.Run("connect timeout", func(t *testing.T) {
		e := probe(t, context.Background(), ip(443), Options{Profiles: tls13, ConnectTimeout: 50 * time.Millisecond, Dialer: blockingDialer{}})
		wantState(t, one(t, e, ProfileTLS13), evidence.StateUnreachable, "connect_timeout")
	})
	t.Run("handshake timeout", func(t *testing.T) {
		srv := silent(t)
		e := probe(t, context.Background(), ip(srv.port), Options{Profiles: tls13, HandshakeTimeout: 100 * time.Millisecond})
		wantState(t, one(t, e, ProfileTLS13), evidence.StateInconclusive, "timeout")
	})
	t.Run("closed without alert", func(t *testing.T) {
		// Read the ClientHello first: closing with unread data sends a reset,
		// which Windows reports as an abort (covered by "reset" below).
		srv := listen(t, func(c net.Conn) { readHello(c); halfClose(c) })
		e := probe(t, context.Background(), ip(srv.port), Options{Profiles: tls13})
		wantState(t, one(t, e, ProfileTLS13), evidence.StateInconclusive, "eof", "connection_reset")
	})
	t.Run("not TLS", func(t *testing.T) {
		srv := listen(t, func(c net.Conn) {
			readHello(c)
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			halfClose(c)
		})
		e := probe(t, context.Background(), ip(srv.port), Options{Profiles: tls13})
		wantState(t, one(t, e, ProfileTLS13), evidence.StateInconclusive, "tls_record_error")
	})
	t.Run("reset", func(t *testing.T) {
		srv := listen(t, func(c net.Conn) {
			readHello(c)
			_ = c.(*net.TCPConn).SetLinger(0) // close sends RST
		})
		e := probe(t, context.Background(), ip(srv.port), Options{Profiles: tls13})
		wantState(t, one(t, e, ProfileTLS13), evidence.StateInconclusive, "connection_reset", "eof")
	})
}

type blockingDialer struct{}

func (blockingDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: ctx.Err()}
}

func TestResolution(t *testing.T) {
	srv := tlsServer(t, &tls.Config{})
	res := &fakeResolver{
		addrs: map[string][]netip.Addr{
			// Two addresses; only the first (after sorting) fits under the cap.
			"capped.test": {netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("::ffff:127.0.0.1"), loopback},
			"zoned.test":  {netip.MustParseAddr("fe80::1%lo0")},
		},
		errs: map[string]error{"broken.test": &net.DNSError{Err: "server misbehaving", Name: "broken.test", IsTemporary: true}},
	}
	e := probe(t, context.Background(), []Target{
		{Host: "capped.test", Port: srv.port}, {Host: "missing.test", Port: srv.port},
		{Host: "broken.test", Port: srv.port}, {Host: "zoned.test", Port: srv.port},
		{Host: "capped.test", Port: closedPort(t)}, // same name, another port: still one resolution
	}, Options{Profiles: []string{ProfileTLS13}, Resolver: res, MaxAddresses: 1, ConnectTimeout: 10 * time.Second})
	if res.callCount() != 4 {
		t.Errorf("%d lookups for 4 distinct names", res.callCount())
	}
	byName := map[string]evidence.Observation{}
	for _, o := range e.Observations {
		if o.Protocol == evidence.ProtocolDNS {
			byName[o.DNS.Name] = o
		}
	}
	wantState(t, byName["missing.test"], evidence.StateUnreachable, "dns_nxdomain")
	wantState(t, byName["broken.test"], evidence.StateUnreachable, "dns_failure")
	wantState(t, byName["zoned.test"], evidence.StateUnreachable, "dns_failure")
	c := byName["capped.test"]
	wantState(t, c, evidence.StateObserved)
	if !slices.Equal(c.DNS.Addresses, []string{"127.0.0.1", "127.0.0.2"}) {
		t.Errorf("capped.test addresses %v (unmapped, deduplicated, sorted)", c.DNS.Addresses)
	}
	if got := len(tlsObs(e, ProfileTLS13)); got != 2 { // capped.test on two ports, first address only
		t.Errorf("%d TLS attempts, want 2: %s", got, dump(e))
	}
	if e.Run.Completeness != evidence.CompletenessPartial || len(e.Run.Truncations) != 1 || e.Run.Truncations[0].Code != "address_cap" || e.Run.Truncations[0].Omitted != 1 {
		t.Errorf("completeness %s truncations %+v", e.Run.Completeness, e.Run.Truncations)
	}
}

func TestFIPSModeExcludesLegacyVersionsWithoutConnecting(t *testing.T) {
	srv := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10})
	o := Options{Profiles: []string{ProfileTLS10, ProfileTLS11, ProfileTLS12}, fipsMode: func() evidence.FIPS140Mode { return evidence.FIPS140On }}
	e := probe(t, context.Background(), []Target{{Host: "127.0.0.1", Port: srv.port}}, o)
	for _, p := range []string{ProfileTLS10, ProfileTLS11} {
		wantState(t, one(t, e, p), evidence.StateUnsupportedByScanner, "fips_mode_excluded")
	}
	wantState(t, one(t, e, ProfileTLS12), evidence.StateObserved)
	if srv.accepts.Load() != 1 {
		t.Errorf("%d connections, want 1", srv.accepts.Load())
	}
	if e.Run.Scanner.CryptoMode.FIPS140 != evidence.FIPS140On {
		t.Errorf("crypto mode %+v", e.Run.Scanner.CryptoMode)
	}
	for _, c := range e.Run.Capabilities {
		if c.ID == "tls.version.tls1.0" && c.Status != evidence.CapabilityRestricted {
			t.Errorf("capability %+v", c)
		}
	}
}

func TestTargetBudget(t *testing.T) {
	srv := silent(t)
	e := probe(t, context.Background(), []Target{{Host: "127.0.0.1", Port: srv.port}},
		Options{Profiles: []string{ProfileTLS10, ProfileTLS11, ProfileTLS12, ProfileTLS13}, Workers: 1,
			TargetTimeout: 150 * time.Millisecond, HandshakeTimeout: 5 * time.Second})
	wantState(t, one(t, e, ProfileTLS10), evidence.StateInconclusive, "budget_exhausted")
	for _, p := range []string{ProfileTLS11, ProfileTLS12, ProfileTLS13} {
		wantState(t, one(t, e, p), evidence.StateNotAttempted, "budget_exhausted")
	}
	if e.Run.Completeness != evidence.CompletenessPartial || len(e.Run.Truncations) != 1 || e.Run.Truncations[0].Omitted != 3 {
		t.Errorf("completeness %s truncations %+v", e.Run.Completeness, e.Run.Truncations)
	}
	if srv.accepts.Load() != 1 {
		t.Errorf("%d connections, want 1", srv.accepts.Load())
	}
}

// Cancellation stops the run promptly, records what was not done, and leaves
// no goroutines behind.
func TestCancellationWithoutLeaks(t *testing.T) {
	srv := silent(t)
	var targets []Target
	for i := range 20 {
		targets = append(targets, Target{Host: "127.0.0.1", Port: srv.port, ServerName: "n" + string(rune('a'+i)) + ".test"})
	}
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	e := probe(t, ctx, targets, Options{Workers: 4, HandshakeTimeout: time.Minute, TargetTimeout: time.Minute})
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Run took %v after cancellation", d)
	}
	if e.Run.Completeness != evidence.CompletenessAborted {
		t.Errorf("completeness %s", e.Run.Completeness)
	}
	counts := map[string]int{}
	for _, o := range e.Observations {
		if o.State == evidence.StateObserved || o.Reason == nil || o.Reason.Code != "canceled" {
			t.Errorf("observation %s: %s %+v", o.Profile, o.State, o.Reason)
		}
		counts[string(o.State)]++
	}
	if counts["inconclusive"] != 4 || counts["not_attempted"] != len(targets)*len(DefaultProfiles)-4 {
		t.Errorf("states %v: want the 4 in-flight attempts inconclusive and the rest not_attempted", counts)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		buf := make([]byte, 1<<16)
		t.Errorf("%d goroutines after Run, %d before:\n%s", n, before, buf[:runtime.Stack(buf, true)])
	}
}

func TestOptionsAndTargetsValidated(t *testing.T) {
	for name, tc := range map[string]struct {
		ts []Target
		o  Options
	}{
		"unknown profile":  {[]Target{{Host: "127.0.0.1", Port: 1}}, Options{Profiles: []string{"tls14"}}},
		"duplicate prof":   {[]Target{{Host: "127.0.0.1", Port: 1}}, Options{Profiles: []string{"tls13", "tls13"}}},
		"too many workers": {[]Target{{Host: "127.0.0.1", Port: 1}}, Options{Workers: MaxWorkers + 1}},
		"port 0":           {[]Target{{Host: "127.0.0.1", Port: 0}}, Options{}},
		"port 70000":       {[]Target{{Host: "127.0.0.1", Port: 70000}}, Options{}}, // D-23
		"IP as SNI":        {[]Target{{Host: "127.0.0.1", Port: 1, ServerName: "127.0.0.1"}}, Options{}},
		"zoned address":    {[]Target{{Host: "fe80::1%eth0", Port: 1}}, Options{}},
		"label conflict":   {[]Target{{Host: "127.0.0.1", Port: 1, Labels: map[string]string{"a": "1"}}, {Host: "127.0.0.1", Port: 1}}, Options{}},
	} {
		if _, _, err := Run(context.Background(), tc.ts, tc.o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The alert adapter is pinned per Go version against real crypto/tls errors
// above; this table pins the mapping itself.
func TestClassifyHandshakeTable(t *testing.T) {
	remote := func(desc string) error { return &net.OpError{Op: "remote error", Err: errors.New("tls: " + desc)} }
	live := context.Background()
	for _, tc := range []struct {
		name   string
		err    error
		pinned bool
		state  evidence.ObservationState
		code   string
	}{
		{"version alert, pinned offer", remote(alertProtocolVersion), true, evidence.StateRejected, "tls_alert"},
		{"version alert, default offer", remote(alertProtocolVersion), false, evidence.StateInconclusive, "tls_alert"},
		{"handshake failure", remote("handshake failure"), true, evidence.StateInconclusive, "tls_alert"},
		{"unknown alert", remote("alert(255)"), true, evidence.StateInconclusive, "tls_alert"},
		{"record header", tls.RecordHeaderError{Msg: "x"}, true, evidence.StateInconclusive, "tls_record_error"},
		{"eof", errors.New("x: " + "EOF"), true, evidence.StateInconclusive, "handshake_error"},
		{"wrapped eof", &net.OpError{Op: "read", Err: errEOF()}, true, evidence.StateInconclusive, "eof"},
		{"verification", &tls.CertificateVerificationError{Err: errors.New("x")}, true, evidence.StateInconclusive, "capture_trust_error"},
		{"aborted", &net.OpError{Op: "read", Err: os.NewSyscallError("read", resetErrnos[1])}, true, evidence.StateInconclusive, "connection_reset"},
		{"other", errors.New("something new"), true, evidence.StateInconclusive, "handshake_error"},
	} {
		o := classifyHandshake(live, tc.err, tc.pinned)
		if o.state != tc.state || o.code != tc.code {
			t.Errorf("%s: %s/%s, want %s/%s", tc.name, o.state, o.code, tc.state, tc.code)
		}
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errTargetBudget)
	if o := classifyHandshake(ctx, errors.New("x"), true); o.code != "budget_exhausted" {
		t.Errorf("budget: %+v", o)
	}
	ctx, cancel = context.WithCancelCause(context.Background())
	cancel(nil)
	if o := classifyHandshake(ctx, errors.New("x"), true); o.code != "canceled" {
		t.Errorf("canceled: %+v", o)
	}
	if got := sanitize("a\x1b[31mb" + strings.Repeat("x", 300)); strings.ContainsRune(got, '\x1b') || len([]rune(got)) > maxDetail+1 {
		t.Errorf("sanitize: %q", got)
	}
}
