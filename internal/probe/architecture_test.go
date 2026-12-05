package probe

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestBoundaries enforces the probe's architectural rules on non-test source:
// no reverse DNS (D-03), no reaching into crypto/tls internals, and no
// dependency on packages other than evidence.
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
		for _, banned := range []string{"LookupAddr", "go:linkname"} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s contains %q", f, banned)
			}
		}
		af, err := parser.ParseFile(fset, f, src, parser.ImportsOnly)
		must(t, err)
		for _, imp := range af.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			switch {
			case path == "reflect", path == "unsafe", path == "os/exec", path == "net/http":
				t.Errorf("%s imports %s", f, path)
			case strings.Contains(path, "/internal/") && !strings.HasSuffix(path, "/internal/evidence"):
				t.Errorf("%s imports %s; the probe depends only on evidence", f, path)
			case strings.Contains(path, "cyclonedx"):
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
}
