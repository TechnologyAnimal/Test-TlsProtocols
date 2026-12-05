package evidence

import (
	"bytes"
	"strings"
	"testing"
)

// Golden IDs pin the derivation. A change here breaks cross-run identity and
// requires a major schema version.
func TestIDGolden(t *testing.T) {
	for got, want := range map[string]string{
		TargetID(TargetDNSName, "api.example.test"): "tgt:2b01445bd6b2a0c9ca3d08a69cdcf1ad",
		EndpointID(TransportTCP, "192.0.2.10", 443): "ep:81ad8c29b3c75b36f266cac2ef13a4bf",
		CertificateID([]byte("x")):                  "cert:sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
		KeyID([]byte("x")):                          "key:sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
		ResultID("r", "1", []string{"b", "a"}):      ResultID("r", "1", []string{"a", "b"}),
		FindingID("r", []string{"b", "a"}):          FindingID("r", []string{"a", "b"}),
	} {
		if got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}

func TestIDLengthDelimitedAndDomainSeparated(t *testing.T) {
	if derive("x:", "d", "ab", "c") == derive("x:", "d", "a", "bc") {
		t.Error("component boundaries are not encoded")
	}
	if derive("x:", "d", "", "a") == derive("x:", "d", "a", "") {
		t.Error("empty components are not encoded")
	}
	if derive("x:", "d1", "a") == derive("x:", "d2", "a") {
		t.Error("domains are not separated")
	}
	if derive("x:", "d", "a") == derive("x:", "d", "a", "") {
		t.Error("arity is not encoded")
	}
	// The same component values in different entity kinds never collide.
	if strings.TrimPrefix(TargetID(TargetDNSName, "a"), PrefixTarget) == strings.TrimPrefix(FindingID(string(TargetDNSName), []string{"a"}), PrefixFinding) {
		t.Error("target and finding share a digest")
	}
	// Results are stable across runs; observations are not.
	o1 := ObservationID("run:1", "tgt:a", "ep:b", ProtocolTLS, "p", 0)
	o2 := ObservationID("run:2", "tgt:a", "ep:b", ProtocolTLS, "p", 0)
	if o1 == o2 {
		t.Error("observation IDs must be unique per run")
	}
}

func TestNewRunID(t *testing.T) {
	id, err := NewRunID(bytes.NewReader(bytes.Repeat([]byte{0xab}, 16)))
	if err != nil || id != "run:"+strings.Repeat("ab", 16) || !reRunID.MatchString(id) {
		t.Fatalf("got %q %v", id, err)
	}
	if _, err := NewRunID(bytes.NewReader(nil)); err == nil {
		t.Fatal("short read accepted")
	}
}

func FuzzIDInjective(f *testing.F) {
	f.Add("ab", "c", "a", "bc")
	f.Add("", "x", "x", "")
	f.Fuzz(func(t *testing.T, a, b, c, d string) {
		same := a == c && b == d
		if (derive("x:", "d", a, b) == derive("x:", "d", c, d)) != same {
			t.Fatalf("derive(%q,%q) vs derive(%q,%q): equality mismatch", a, b, c, d)
		}
	})
}
