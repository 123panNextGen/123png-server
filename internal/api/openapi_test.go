package api

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestOpenAPIContract keeps docs/openapi.yaml in sync with the routes we
// actually register, and verifies that all local $refs resolve.
func TestOpenAPIContract(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	if v, _ := raw["openapi"].(string); !strings.HasPrefix(v, "3.") {
		t.Fatalf("unexpected openapi version %q", v)
	}
	info, _ := raw["info"].(map[string]any)
	if info == nil || info["title"] == "" || info["version"] == "" {
		t.Fatal("info.title and info.version are required")
	}
	if _, ok := raw["security"].([]any); !ok {
		t.Fatal("top-level security is missing")
	}
	components, _ := raw["components"].(map[string]any)
	if components == nil {
		t.Fatal("components are missing")
	}

	paths, ok := raw["paths"].(map[string]any)
	if !ok || len(paths) == 0 {
		t.Fatal("paths are missing")
	}

	documented := make(map[string]bool)
	for path, itemAny := range paths {
		item, ok := itemAny.(map[string]any)
		if !ok {
			t.Fatalf("path %s is not an object", path)
		}
		for key, opAny := range item {
			method := strings.ToUpper(key)
			if method == "PARAMETERS" {
				continue
			}
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			default:
				continue
			}
			op, ok := opAny.(map[string]any)
			if !ok {
				t.Fatalf("%s %s is not an object", method, path)
			}
			if _, ok := op["responses"].(map[string]any); !ok {
				t.Fatalf("%s %s has no responses", method, path)
			}
			// HEAD is automatically served by GET patterns in net/http.
			if method == "HEAD" {
				continue
			}
			documented[method+" "+path] = true
		}
	}

	api := newTestAPI(t, testAPIOptions{metricsEnabled: true})
	implemented := make(map[string]bool)
	for _, pattern := range api.server.patterns {
		if pattern == "/" {
			// JSON 404 fallback, not part of the public contract.
			continue
		}
		implemented[pattern] = true
	}

	var missing, extra []string
	for op := range implemented {
		if !documented[op] {
			missing = append(missing, op)
		}
	}
	for op := range documented {
		if !implemented[op] {
			extra = append(extra, op)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("OpenAPI drift:\n  implemented but undocumented: %v\n  documented but not implemented: %v", missing, extra)
	}

	// Public endpoints must not inherit the global security requirement.
	for _, p := range []string{"/healthz", "/readyz", "/metrics", "/api/v1/shares/{token}/content", "/api/v1/shares/{token}/p2p"} {
		item, ok := paths[p].(map[string]any)
		if !ok {
			t.Fatalf("missing public path %s", p)
		}
		for method, opAny := range item {
			if method == "parameters" {
				continue
			}
			op, ok := opAny.(map[string]any)
			if !ok {
				continue
			}
			sec, ok := op["security"].([]any)
			if !ok || len(sec) != 0 {
				t.Errorf("%s %s must declare an empty security list", strings.ToUpper(method), p)
			}
		}
	}

	walkRefs(t, raw, raw, "#")
}

func walkRefs(t *testing.T, root, node any, where string) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if !strings.HasPrefix(ref, "#/") {
				t.Errorf("%s: only local refs are allowed, got %q", where, ref)
				return
			}
			if resolveRef(root, ref) == nil {
				t.Errorf("%s: unresolved $ref %q", where, ref)
			}
		}
		for k, child := range v {
			walkRefs(t, root, child, where+"/"+k)
		}
	case []any:
		for i, child := range v {
			walkRefs(t, root, child, where+"/"+strconv.Itoa(i))
		}
	}
}

func resolveRef(root any, ref string) any {
	cur := root
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[part]
		if !ok {
			return nil
		}
	}
	return cur
}
