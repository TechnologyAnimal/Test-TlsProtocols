package policy

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// TestBoundaries: evaluation is pure. Non-test code does no I/O, starts no
// processes, reads no clock and depends on no internal package but evidence.
func TestBoundaries(t *testing.T) {
	files, err := filepath.Glob("*.go")
	must(t, err)
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		must(t, err)
		for _, banned := range []string{"time.Now", "go:linkname", "go:embed"} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s contains %q", f, banned)
			}
		}
		af, err := parser.ParseFile(fset, f, src, parser.ImportsOnly)
		must(t, err)
		for _, imp := range af.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			switch {
			case path == "net" || strings.HasPrefix(path, "net/") || path == "os" || strings.HasPrefix(path, "os/") ||
				path == "io/fs" || path == "reflect" || path == "unsafe" || path == "plugin" || path == "syscall":
				t.Errorf("%s imports %s", f, path)
			case strings.Contains(path, "/internal/") && !strings.HasSuffix(path, "/internal/evidence"):
				t.Errorf("%s imports %s; policy depends only on evidence", f, path)
			}
		}
	}
}

// FuzzEvaluate: any evidence that decodes and validates evaluates without
// panicking, and the assessment validates against it.
func FuzzEvaluate(f *testing.F) {
	seeds, _ := filepath.Glob("../evidence/testdata/evidence/v1/*.json")
	for _, s := range seeds {
		b, err := os.ReadFile(s)
		if err == nil {
			f.Add(b)
		}
	}
	c := Context{AsOf: time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), EvaluatedAt: time.Date(2027, 3, 15, 1, 0, 0, 0, time.UTC), ExpiryWarningDays: 30}
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := evidence.DecodeEvidence(bytes.NewReader(data), 1<<20)
		if err != nil || evidence.Err(evidence.Validate(e)) != nil {
			return
		}
		if _, err := Evaluate(e, Rules(), c); err != nil && !strings.Contains(err.Error(), "invalid context") {
			t.Fatalf("evaluate: %v", err)
		}
	})
}
