package evidence_test

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	ev "github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

const (
	evidenceSchema   = "../../schema/v1/evidence.schema.json"
	assessmentSchema = "../../schema/v1/assessment.schema.json"
)

func compileSchema(t *testing.T, path string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	c.AssertContent()
	f, err := os.Open(path)
	mustT(t, err)
	defer f.Close()
	doc, err := jsonschema.UnmarshalJSON(f)
	mustT(t, err)
	mustT(t, c.AddResource(path, doc))
	s, err := c.Compile(path)
	mustT(t, err)
	return s
}

func schemaValidate(t *testing.T, s *jsonschema.Schema, b []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	mustT(t, err)
	return s.Validate(inst)
}

func TestFixturesMatchJSONSchema(t *testing.T) {
	es, as := compileSchema(t, evidenceSchema), compileSchema(t, assessmentSchema)
	for _, p := range []string{fixtureEvidence, fixtureMinimal} {
		if err := schemaValidate(t, es, readFixture(t, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if err := schemaValidate(t, as, readFixture(t, fixtureAssessment)); err != nil {
		t.Errorf("assessment: %v", err)
	}

	// Negative controls: the schema rejects structural violations.
	raw := readFixture(t, fixtureEvidence)
	for name, mut := range map[string]func(m map[string]any){
		"unknown state":     func(m map[string]any) { m["observations"].([]any)[0].(map[string]any)["state"] = "maybe" },
		"missing run":       func(m map[string]any) { delete(m, "run") },
		"port zero":         func(m map[string]any) { m["endpoints"].([]any)[0].(map[string]any)["port"] = 0 },
		"non-UTC timestamp": func(m map[string]any) { m["run"].(map[string]any)["started_at"] = "2026-12-04T10:00:00+01:00" },
		"bad cert id":       func(m map[string]any) { m["certificates"].([]any)[0].(map[string]any)["id"] = "cert:sha1:00" },
		"kind":              func(m map[string]any) { m["kind"] = "assessment" },
		"major version":     func(m map[string]any) { m["schema_version"] = "2.0.0" },
	} {
		var m map[string]any
		mustT(t, json.Unmarshal(raw, &m))
		mut(m)
		b, err := json.Marshal(m)
		mustT(t, err)
		if schemaValidate(t, es, b) == nil {
			t.Errorf("schema accepted %s", name)
		}
	}
	// Unknown fields are tolerated (ADR-012).
	var m map[string]any
	mustT(t, json.Unmarshal(raw, &m))
	m["future_field"] = 1
	b, _ := json.Marshal(m)
	if err := schemaValidate(t, es, b); err != nil {
		t.Errorf("schema rejected an unknown field: %v", err)
	}
}

var enumValues = map[reflect.Type][]string{}

func registerEnum[T ~string](vals []T) {
	s := make([]string, len(vals))
	for i, v := range vals {
		s[i] = string(v)
	}
	enumValues[reflect.TypeOf(vals).Elem()] = s
}

func init() {
	registerEnum(ev.ObservationStates)
	registerEnum(ev.Outcomes)
	registerEnum(ev.Protocols)
	registerEnum(ev.TargetKinds)
	registerEnum(ev.Transports)
	registerEnum(ev.CapabilityStatuses)
	registerEnum(ev.Completenesses)
	registerEnum(ev.FIPS140Modes)
	registerEnum(ev.TrustProfileKinds)
	registerEnum(ev.PathStatuses)
	registerEnum(ev.CheckResults)
	registerEnum(ev.RelationshipTypes)
	registerEnum(ev.Severities)
	registerEnum(ev.Lifecycles)
	registerEnum(ev.AlgorithmPrimitives)
	registerEnum(ev.IANARegistries)
}

type jsonField struct {
	name     string
	required bool
	typ      reflect.Type
}

func fieldsOf(t reflect.Type) []jsonField {
	var out []jsonField
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			panic("untagged field " + t.Name() + "." + f.Name)
		}
		out = append(out, jsonField{name: name, required: !strings.Contains(opts, "omitempty"), typ: f.Type})
	}
	return out
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		if t == reflect.TypeOf([]byte(nil)) {
			return t
		}
		t = t.Elem()
	}
	return t
}

// TestSchemaInSyncWithTypes checks, for every struct reachable from the two
// document roots, that schema properties equal the Go JSON fields, that
// "required" equals the non-omitempty fields, and that enums list exactly the
// Go values.
func TestSchemaInSyncWithTypes(t *testing.T) {
	for path, root := range map[string]reflect.Type{evidenceSchema: reflect.TypeOf(ev.Evidence{}), assessmentSchema: reflect.TypeOf(ev.Assessment{})} {
		var schema map[string]any
		mustT(t, json.Unmarshal(readFixture(t, path), &schema))
		defs, _ := schema["$defs"].(map[string]any)
		visited := map[reflect.Type]bool{}
		var check func(typ reflect.Type, node map[string]any, where string)
		check = func(typ reflect.Type, node map[string]any, where string) {
			if visited[typ] {
				return
			}
			visited[typ] = true
			props, _ := node["properties"].(map[string]any)
			var req []string
			for _, r := range asSlice(node["required"]) {
				req = append(req, r.(string))
			}
			var goNames, goReq []string
			for _, f := range fieldsOf(typ) {
				goNames = append(goNames, f.name)
				if f.required {
					goReq = append(goReq, f.name)
				}
				p, ok := props[f.name].(map[string]any)
				if !ok {
					t.Errorf("%s: %s.%s missing from schema", path, where, f.name)
					continue
				}
				ft := deref(f.typ)
				if p["type"] == "array" {
					p, _ = p["items"].(map[string]any)
				}
				if vals, isEnum := enumValues[ft]; isEnum {
					if got := asStrings(p["enum"]); !slices.Equal(got, vals) {
						t.Errorf("%s: %s.%s enum %v, Go %v", path, where, f.name, got, vals)
					}
				}
				if ft == reflect.TypeOf(time.Time{}) && p["format"] != "date-time" {
					t.Errorf("%s: %s.%s should be date-time", path, where, f.name)
				}
				if ft.Kind() == reflect.Struct && ft != reflect.TypeOf(time.Time{}) {
					ref, _ := p["$ref"].(string)
					def, ok := defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
					if !ok || strings.TrimPrefix(ref, "#/$defs/") != ft.Name() {
						t.Errorf("%s: %s.%s should $ref #/$defs/%s, got %q", path, where, f.name, ft.Name(), ref)
						continue
					}
					check(ft, def, ft.Name())
				}
			}
			var schemaNames []string
			for k := range props {
				schemaNames = append(schemaNames, k)
			}
			sort.Strings(goNames)
			sort.Strings(schemaNames)
			sort.Strings(goReq)
			sort.Strings(req)
			if !slices.Equal(goNames, schemaNames) {
				t.Errorf("%s: %s properties %v, Go %v", path, where, schemaNames, goNames)
			}
			if !slices.Equal(goReq, req) {
				t.Errorf("%s: %s required %v, Go %v", path, where, req, goReq)
			}
		}
		check(root, schema, root.Name())
		for name := range defs {
			found := false
			for typ := range visited {
				found = found || typ.Name() == name
			}
			if !found {
				t.Errorf("%s: $defs/%s is not reachable from %s", path, name, root.Name())
			}
		}
	}
}

func asSlice(v any) []any { s, _ := v.([]any); return s }

func asStrings(v any) []string {
	var out []string
	for _, x := range asSlice(v) {
		out = append(out, x.(string))
	}
	return out
}
