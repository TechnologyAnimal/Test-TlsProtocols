package evidence_test

import (
	"bytes"
	"os"
	"testing"

	ev "github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Evidence and assessment documents are untrusted input. Decoding and
// validation must never panic, and any document that decodes must re-encode
// to a canonical form that is a fixed point.

func addSeeds(f *testing.F, paths ...string) {
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"schema_version":"1.0.0","kind":"evidence"}`))
	f.Add([]byte(`{"schema_version":"1.9.0","kind":"evidence","observations":[{"state":"x","tls":{},"dns":{}}]}`))
	f.Add([]byte(`{"schema_version":"1.0.0","kind":"assessment","results":[{"outcome":"pass"}]}`))
	f.Add([]byte(`[]`))
}

func FuzzDecodeEvidence(f *testing.F) {
	addSeeds(f, fixtureEvidence, fixtureMinimal)
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := ev.DecodeEvidence(bytes.NewReader(data), 1<<20)
		if err != nil {
			return
		}
		_ = ev.Validate(e)
		b1, err := ev.Marshal(e)
		if err != nil {
			return
		}
		e2, err := ev.DecodeEvidence(bytes.NewReader(b1), 0)
		if err != nil {
			t.Fatalf("canonical output does not decode: %v", err)
		}
		b2, err := ev.Marshal(e2)
		if err != nil || !bytes.Equal(b1, b2) {
			t.Fatalf("canonical form is not a fixed point")
		}
	})
}

func FuzzDecodeAssessment(f *testing.F) {
	addSeeds(f, fixtureAssessment)
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := ev.DecodeAssessment(bytes.NewReader(data), 1<<20)
		if err != nil {
			return
		}
		_ = ev.ValidateAssessment(a, nil)
		b1, err := ev.MarshalAssessment(a)
		if err != nil {
			return
		}
		a2, err := ev.DecodeAssessment(bytes.NewReader(b1), 0)
		if err != nil {
			t.Fatalf("canonical output does not decode: %v", err)
		}
		if b2, err := ev.MarshalAssessment(a2); err != nil || !bytes.Equal(b1, b2) {
			t.Fatalf("canonical form is not a fixed point")
		}
	})
}
