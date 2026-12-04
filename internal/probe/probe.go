package probe

import (
	"cmp"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Resolver resolves DNS names to addresses. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens TCP connections. *net.Dialer implements it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Limits (docs/specifications/tls-probing.md, "Limits").
const (
	DefaultWorkers          = 16
	MaxWorkers              = 256
	DefaultConnectTimeout   = 3 * time.Second
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultResolveTimeout   = 5 * time.Second
	DefaultTargetTimeout    = 30 * time.Second
	DefaultMaxAddresses     = 16
)

// Options configure a run. Zero values take the defaults above.
type Options struct {
	Profiles         []string // default DefaultProfiles; order is kept
	Workers          int      // concurrent attempts, at most MaxWorkers
	ConnectTimeout   time.Duration
	HandshakeTimeout time.Duration
	ResolveTimeout   time.Duration
	TargetTimeout    time.Duration // budget for all attempts against one target, from its first attempt
	MaxAddresses     int           // resolved addresses probed per name; the rest are truncated

	ScannerName    string // default "test-tls-protocols"
	ScannerVersion string // default "devel"

	Resolver Resolver         // default net.DefaultResolver
	Dialer   Dialer           // default &net.Dialer{}
	Now      func() time.Time // default time.Now
	Rand     io.Reader        // run ID source; default crypto/rand

	fipsMode func() evidence.FIPS140Mode // test seam; default reads crypto/fips140
}

func (o Options) withDefaults() (Options, error) {
	if len(o.Profiles) == 0 {
		o.Profiles = DefaultProfiles
	}
	if err := checkProfiles(o.Profiles); err != nil {
		return o, err
	}
	if o.Workers == 0 {
		o.Workers = DefaultWorkers
	}
	if o.Workers < 1 || o.Workers > MaxWorkers {
		return o, fmt.Errorf("probe: workers %d outside 1–%d", o.Workers, MaxWorkers)
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{{&o.ConnectTimeout, DefaultConnectTimeout}, {&o.HandshakeTimeout, DefaultHandshakeTimeout}, {&o.ResolveTimeout, DefaultResolveTimeout}, {&o.TargetTimeout, DefaultTargetTimeout}} {
		if *d.v == 0 {
			*d.v = d.def
		}
		if *d.v < 0 {
			return o, errors.New("probe: timeouts must be positive")
		}
	}
	if o.MaxAddresses == 0 {
		o.MaxAddresses = DefaultMaxAddresses
	}
	if o.MaxAddresses < 1 {
		return o, errors.New("probe: MaxAddresses must be positive")
	}
	o.ScannerName = cmp.Or(o.ScannerName, "test-tls-protocols")
	o.ScannerVersion = cmp.Or(o.ScannerVersion, "devel")
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Dialer == nil {
		o.Dialer = &net.Dialer{}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	if o.fipsMode == nil {
		o.fipsMode = runtimeFIPSMode
	}
	return o, nil
}

func runtimeFIPSMode() evidence.FIPS140Mode {
	switch {
	case fips140.Enforced():
		return evidence.FIPS140Only
	case fips140.Enabled():
		return evidence.FIPS140On
	}
	return evidence.FIPS140Off
}

// configDigest identifies the settings that affect what a run can observe, so
// runs can be compared like for like.
func (o Options) configDigest() string {
	b, _ := json.Marshal(map[string]any{
		"profiles": o.Profiles, "connect_timeout": o.ConnectTimeout.String(), "handshake_timeout": o.HandshakeTimeout.String(),
		"resolve_timeout": o.ResolveTimeout.String(), "target_timeout": o.TargetTimeout.String(), "max_addresses": o.MaxAddresses,
	})
	return evidence.DigestBytes(b)
}

// job is one TLS attempt.
type job struct {
	t       *prepared
	addr    netip.Addr
	profile string
}

// result is what one attempt produced. done is false for jobs never started.
type result struct {
	done        bool
	started     time.Time
	completed   time.Time
	out         outcome // when not observed
	observed    bool
	cs          tls.ConnectionState
	unsupported bool
}

// budget is a per-target time budget, started by the target's first attempt.
type budget struct {
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
}

func (b *budget) start(parent context.Context, d time.Duration) context.Context {
	b.once.Do(func() { b.ctx, b.cancel = context.WithTimeoutCause(parent, d, errTargetBudget) })
	return b.ctx
}

type runner struct {
	o       Options
	mode    evidence.FIPS140Mode
	budgets map[*prepared]*budget
}

// Run probes targets and returns validated evidence. Validation warnings are
// returned with a nil error. Canceling ctx stops the run early; the evidence
// then records what was and was not done (completeness "aborted").
func Run(ctx context.Context, targets []Target, opts Options) (*evidence.Evidence, []evidence.Issue, error) {
	o, err := opts.withDefaults()
	if err != nil {
		return nil, nil, err
	}
	ts, err := prepare(targets)
	if err != nil {
		return nil, nil, err
	}
	runID, err := evidence.NewRunID(o.Rand)
	if err != nil {
		return nil, nil, err
	}
	r := &runner{o: o, mode: o.fipsMode(), budgets: map[*prepared]*budget{}}
	start := o.Now().UTC()
	b := evidence.NewBuilder(evidence.Run{
		ID: runID, StartedAt: start, CompletedAt: start, ConfigDigest: o.configDigest(),
		Scanner: evidence.Scanner{Name: o.ScannerName, Version: o.ScannerVersion, GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH,
			CryptoMode: evidence.CryptoMode{FIPS140: r.mode, ModuleVersion: fips140.Version()}},
		Capabilities: capabilities(r.mode),
		Limitations:  limitations(),
		Completeness: evidence.CompletenessComplete,
	})
	tids := map[*prepared]string{}
	for _, t := range ts {
		if tids[t], err = b.AddTarget(t.Host, t.Labels); err != nil {
			return nil, nil, err
		}
	}

	// Phase 1: resolve each DNS name once.
	resolved := r.resolveAll(ctx, ts)
	var truncs []evidence.Truncation
	for _, name := range sortedKeys(resolved) {
		res := resolved[name]
		obs := evidence.Observation{TargetID: res.targetID(tids), Protocol: evidence.ProtocolDNS, Profile: "resolve",
			StartedAt: res.started, CompletedAt: res.completed, DNS: &evidence.DNSObservation{Name: name}}
		if res.err == nil {
			obs.State = evidence.StateObserved
			for _, a := range res.addrs {
				obs.DNS.Addresses = append(obs.DNS.Addresses, a.String())
			}
		} else {
			obs.State, obs.Reason = res.err.state, res.err.reason()
		}
		if _, err := b.AddObservation(obs); err != nil {
			return nil, nil, err
		}
		if n := len(res.addrs); n > r.o.MaxAddresses {
			truncs = append(truncs, evidence.Truncation{Code: "address_cap",
				Detail: fmt.Sprintf("%s: %d of %d resolved addresses probed", name, r.o.MaxAddresses, n), Omitted: n - r.o.MaxAddresses})
		}
	}

	// Phase 2: one attempt per target × address × profile.
	var jobs []job
	for _, t := range ts {
		addrs := []netip.Addr{}
		if t.kind == evidence.TargetIPAddress {
			addrs = append(addrs, netip.MustParseAddr(t.name))
		} else if res := resolved[t.name]; res.err == nil {
			addrs = res.addrs[:min(len(res.addrs), r.o.MaxAddresses)]
		}
		for _, a := range addrs {
			ep, err := b.AddEndpoint(a, t.Port)
			if err != nil {
				return nil, nil, err
			}
			b.Relate(evidence.RelResolvesTo, tids[t], ep)
			for _, p := range r.o.Profiles {
				jobs = append(jobs, job{t: t, addr: a, profile: p})
			}
		}
		r.budgets[t] = &budget{}
	}
	results := r.runPool(ctx, jobs)
	for _, bg := range r.budgets {
		if bg.cancel != nil {
			bg.cancel()
		}
	}

	notAttempted := map[string]int{}
	for i, j := range jobs {
		res := results[i]
		if !res.done {
			now := o.Now().UTC()
			res = result{done: true, started: now, completed: now, out: outcome{evidence.StateNotAttempted, "canceled", "the run was canceled before this attempt started"}}
		}
		if res.out.state == evidence.StateNotAttempted {
			notAttempted[res.out.code]++
		}
		if err := r.record(b, tids[j.t], j, res); err != nil {
			return nil, nil, err
		}
	}

	run := b.Run()
	run.CompletedAt = o.Now().UTC()
	for _, code := range sortedKeys(notAttempted) {
		truncs = append(truncs, evidence.Truncation{Code: code, Detail: "TLS attempts not started", Omitted: notAttempted[code]})
	}
	run.Truncations = truncs
	switch {
	case ctx.Err() != nil:
		run.Completeness = evidence.CompletenessAborted
	case len(truncs) > 0:
		run.Completeness = evidence.CompletenessPartial
	}
	return b.Build()
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// prepare validates, normalizes, deduplicates and orders the targets. Targets
// with the same name and port but different SNI are kept, distinguished by
// observation sequence.
func prepare(targets []Target) ([]*prepared, error) {
	type key struct {
		name string
		port int
		sni  string
	}
	byKey := map[key]*prepared{}
	var out []*prepared
	for _, t := range targets {
		p, err := t.normalize()
		if err != nil {
			return nil, err
		}
		k := key{p.name, p.Port, p.sni}
		if prev, ok := byKey[k]; ok {
			if fmt.Sprint(prev.Labels) != fmt.Sprint(p.Labels) {
				return nil, fmt.Errorf("%w: %s:%d given twice with different labels", ErrInvalidTarget, p.name, p.Port)
			}
			continue
		}
		pp := p
		byKey[k] = &pp
		out = append(out, &pp)
	}
	slices.SortFunc(out, func(a, b *prepared) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.Port, b.Port), cmp.Compare(a.sni, b.sni))
	})
	for i := 1; i < len(out); i++ {
		if out[i].name == out[i-1].name && out[i].Port == out[i-1].Port {
			out[i].seq = out[i-1].seq + 1
		}
	}
	return out, nil
}

// resolution is the outcome of resolving one DNS name.
type resolution struct {
	targets   []*prepared
	started   time.Time
	completed time.Time
	addrs     []netip.Addr // sorted, unmapped, without zones
	err       *outcome
}

func (r resolution) targetID(tids map[*prepared]string) string { return tids[r.targets[0]] }

func (r *runner) resolveAll(ctx context.Context, ts []*prepared) map[string]resolution {
	out := map[string]resolution{}
	var names []string
	for _, t := range ts {
		if t.kind != evidence.TargetDNSName {
			continue
		}
		res, seen := out[t.name]
		if !seen {
			names = append(names, t.name)
		}
		res.targets = append(res.targets, t)
		out[t.name] = res
	}
	var mu sync.Mutex
	parallel(ctx, r.o.Workers, len(names), func(i int) {
		res := r.resolve(ctx, names[i])
		mu.Lock()
		defer mu.Unlock()
		res.targets = out[names[i]].targets
		out[names[i]] = res
	})
	for _, n := range names { // never started: canceled before resolution
		if res := out[n]; res.started.IsZero() {
			now := r.o.Now().UTC()
			res.started, res.completed = now, now
			res.err = &outcome{evidence.StateNotAttempted, "canceled", "the run was canceled before resolution started"}
			out[n] = res
		}
	}
	return out
}

func (r *runner) resolve(ctx context.Context, name string) (res resolution) {
	res = resolution{started: r.o.Now().UTC()}
	defer func() { res.completed = r.o.Now().UTC() }()
	if ctx.Err() != nil {
		res.err = &outcome{evidence.StateNotAttempted, "canceled", "the run was canceled before resolution started"}
		return res
	}
	rctx, cancel := context.WithTimeoutCause(ctx, r.o.ResolveTimeout, errResolveTimeout)
	defer cancel()
	addrs, err := r.o.Resolver.LookupNetIP(rctx, "ip", name)
	if err != nil {
		o := classifyResolve(rctx, err)
		res.err = &o
		return res
	}
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if a.Zone() != "" || !a.IsValid() || seen[a] {
			continue // a zoned address is not a stable endpoint identity
		}
		seen[a] = true
		res.addrs = append(res.addrs, a)
	}
	slices.SortFunc(res.addrs, netip.Addr.Compare)
	if len(res.addrs) == 0 {
		res.err = &outcome{evidence.StateUnreachable, "dns_failure", "the name resolved to no usable address"}
	}
	return res
}

func classifyResolve(ctx context.Context, err error) outcome {
	if o, ok := interrupted(ctx, outcome{evidence.StateUnreachable, "dns_failure", "no answer within the resolution timeout"}); ok {
		return o
	}
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return outcome{evidence.StateUnreachable, "dns_nxdomain", "no such host"}
	}
	return outcome{evidence.StateUnreachable, "dns_failure", detail(err)}
}

// parallel runs fn(0..n-1) on at most workers goroutines and stops handing out
// work when ctx is done. It returns when every started call has returned.
func parallel(ctx context.Context, workers, n int, fn func(i int)) {
	work := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, n) {
		wg.Go(func() {
			for i := range work {
				fn(i)
			}
		})
	}
feed:
	for i := range n {
		select {
		case work <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
}

func (r *runner) runPool(ctx context.Context, jobs []job) []result {
	results := make([]result, len(jobs))
	parallel(ctx, r.o.Workers, len(jobs), func(i int) { results[i] = r.attempt(ctx, jobs[i]) })
	return results
}

// attempt makes one TLS attempt: at most one TCP connection, one handshake.
func (r *runner) attempt(ctx context.Context, j job) (res result) {
	res = result{done: true, started: r.o.Now().UTC()}
	defer func() { res.completed = r.o.Now().UTC() }()

	if code, detail, cannot := scannerCannot(j.profile, r.mode); cannot {
		res.unsupported = true
		res.out = outcome{evidence.StateUnsupportedByScanner, code, detail}
		return res
	}
	tctx := r.budgets[j.t].start(ctx, r.o.TargetTimeout)
	if tctx.Err() != nil {
		res.out = outcome{evidence.StateNotAttempted, "canceled", "the run was canceled before this attempt started"}
		if errors.Is(context.Cause(tctx), errTargetBudget) {
			res.out = outcome{evidence.StateNotAttempted, "budget_exhausted", "the target's time budget ran out before this attempt started"}
		}
		return res
	}

	dctx, cancelDial := context.WithTimeoutCause(tctx, r.o.ConnectTimeout, errConnectTimeout)
	defer cancelDial()
	conn, err := r.o.Dialer.DialContext(dctx, "tcp", netip.AddrPortFrom(j.addr, uint16(j.t.Port)).String()) //nolint:gosec // Port is validated to 1–65535
	if err != nil {
		res.out = classifyDial(dctx, err)
		return res
	}
	defer func() { _ = conn.Close() }() // also closes the TLS client; no close_notify is needed for evidence

	hctx, cancelHS := context.WithTimeoutCause(tctx, r.o.HandshakeTimeout, errHandshakeTimeout)
	defer cancelHS()
	if dl, ok := hctx.Deadline(); ok {
		// Backstop only: the context governs, so its cause names the limit.
		_ = conn.SetDeadline(dl.Add(time.Second))
	}
	tc := tls.Client(conn, clientConfig(j.profile, j.t.sni))
	if err := tc.HandshakeContext(hctx); err != nil {
		res.out = classifyHandshake(hctx, err, profileVersion[j.profile] != 0)
		return res
	}
	res.observed = true
	res.cs = tc.ConnectionState()
	return res
}

// record adds one attempt's observation, with any certificates and group
// algorithm it references.
func (r *runner) record(b *evidence.Builder, targetID string, j job, res result) error {
	ep := evidence.EndpointID(evidence.TransportTCP, j.addr.String(), j.t.Port)
	o := evidence.Observation{TargetID: targetID, EndpointID: ep, Protocol: evidence.ProtocolTLS, Profile: j.profile, Sequence: j.t.seq,
		StartedAt: res.started, CompletedAt: res.completed, TLS: &evidence.TLSObservation{Requested: requested(j.profile, j.t.sni)}}
	if !res.unsupported && res.out.state != evidence.StateNotAttempted {
		o.TLS.Effective = effective(j.profile, j.t.sni)
	}
	if !res.observed {
		o.State, o.Reason = res.out.state, res.out.reason()
		_, err := b.AddObservation(o)
		return err
	}
	cs := res.cs
	o.State = evidence.StateObserved
	o.Limitations = []string{"tls.peer_signature_scheme_unobservable"}
	n := &evidence.TLSNegotiated{Version: evidence.Version(cs.Version), CipherSuite: evidence.CipherSuite(cs.CipherSuite),
		ALPN: cs.NegotiatedProtocol, HelloRetryRequest: cs.HelloRetryRequest, ECHAccepted: cs.ECHAccepted, Resumed: cs.DidResume,
		PeerCertificates: []string{}}
	if cs.CurveID != 0 {
		g := evidence.Group(uint16(cs.CurveID))
		n.Group = &g
		if err := addGroupAlgorithm(b, g); err != nil {
			return err
		}
	}
	for _, c := range cs.PeerCertificates {
		id, err := addCertificate(b, c)
		if err != nil {
			return err
		}
		n.PeerCertificates = append(n.PeerCertificates, id)
	}
	o.TLS.Negotiated = n
	_, err := b.AddObservation(o)
	return err
}

func addCertificate(b *evidence.Builder, c *x509.Certificate) (string, error) {
	if len(c.Raw) > evidence.MaxCertificateDER {
		return "", fmt.Errorf("probe: presented certificate of %d bytes exceeds %d", len(c.Raw), evidence.MaxCertificateDER)
	}
	return b.AddCertificate(c)
}

func addGroupAlgorithm(b *evidence.Builder, g evidence.IANAValue) error {
	id, known := evidence.GroupAlgorithmID(g.Code)
	if known {
		return b.AddAlgorithms(id)
	}
	name := cmp.Or(g.Name, id)
	_, err := b.AddAlgorithm(evidence.Algorithm{ID: id, Name: name, Family: "unknown", Primitive: evidence.PrimitiveUnknown,
		IANA: []evidence.IANAReference{{Registry: evidence.RegistryTLSSupportedGroup, Code: g.Code, Name: g.Name}}})
	return err
}

func capabilities(mode evidence.FIPS140Mode) []evidence.Capability {
	legacy := evidence.Capability{Status: evidence.CapabilityAvailable}
	if mode != evidence.FIPS140Off {
		legacy = evidence.Capability{Status: evidence.CapabilityRestricted, Detail: "FIPS 140-3 mode limits the client to TLS 1.2 and 1.3"}
	}
	tls10, tls11 := legacy, legacy
	tls10.ID, tls11.ID = "tls.version.tls1.0", "tls.version.tls1.1"
	return []evidence.Capability{
		{ID: "tls.version.ssl3.0", Status: evidence.CapabilityUnavailable, Detail: "Go crypto/tls has no SSL 3.0 client"},
		tls10, tls11,
		{ID: "tls.version.tls1.2", Status: evidence.CapabilityAvailable},
		{ID: "tls.version.tls1.3", Status: evidence.CapabilityAvailable},
		{ID: "tls.session_resumption", Status: evidence.CapabilityRestricted, Detail: "disabled by design: every attempt is a full handshake"},
	}
}

func limitations() []evidence.Limitation {
	return []evidence.Limitation{
		{Code: "tls.peer_signature_scheme_unobservable", Detail: "crypto/tls does not expose the signature scheme the server used; it is never inferred"},
		{Code: "tls.effective_offer_partial", Detail: "groups, cipher suites and signature schemes follow crypto/tls defaults, which depend on the Go version, GODEBUG and FIPS mode; only pinned versions are recorded as the effective offer"},
	}
}
