package detect

import (
	"sort"
	"strconv"
	"strings"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

// WalkJSON visits every string leaf of a decoded JSON value, reporting its
// dotted path (e.g. "headers.Authorization", "items[2]") as the location. The
// leaf's key name is used for keyed detection.
func (s Set) WalkJSON(prefix string, v any, fn func(path string, f Finding)) {
	s.mapJSON(prefix, v, func(path, str string) string {
		for _, f := range s.Detect(leafKey(path), str) {
			fn(path, f)
		}
		return str
	})
}

// RedactJSON returns a copy of a decoded JSON value with every detected
// secret replaced by its nhi.Marker. Existing markers are left untouched.
func (s Set) RedactJSON(v any) any {
	return s.mapJSON("", v, func(path, str string) string { return s.RedactString(leafKey(path), str) })
}

// RedactString replaces every detected secret in value with its marker.
func (s Set) RedactString(key, value string) string {
	for _, f := range s.Detect(key, value) {
		if !f.IsMarker() {
			value = strings.ReplaceAll(value, f.Secret, markerFor(f))
		}
	}
	return value
}

func markerFor(f Finding) string {
	return nhi.MarkerPrefix + f.Fingerprint().ID + " " + f.Hint() + "]"
}

// mapJSON rebuilds v, passing every string leaf through fn. Object keys are
// visited in sorted order so callbacks are deterministic.
func (s Set) mapJSON(prefix string, v any, fn func(path, str string) string) any {
	switch t := v.(type) {
	case string:
		return fn(prefix, t)
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(t))
		for _, k := range keys {
			out[k] = s.mapJSON(childPath(prefix, t, k), t[k], fn)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = s.mapJSON(prefix+"["+strconv.Itoa(i)+"]", e, fn)
		}
		return out
	default:
		return v
	}
}

// childPath names the location of t[k]. Two common encodings put the real key
// in data rather than in the object key, and both are unwrapped so keyed
// detection sees it:
//   - name/value pairs: {"name":"token","value":"..."} (Bedrock parameters,
//     OTLP {"key":..., "value":...} attributes) -> prefix.token
//   - OTLP AnyValue wrappers: {"stringValue":"..."} -> prefix
func childPath(prefix string, t map[string]any, k string) string {
	if k == "value" {
		for _, nameKey := range []string{"name", "key"} {
			if n, ok := t[nameKey].(string); ok && n != "" {
				return join(prefix, n)
			}
		}
	}
	if len(t) == 1 && strings.HasSuffix(k, "Value") {
		return prefix
	}
	return join(prefix, k)
}

func join(prefix, k string) string {
	if prefix == "" {
		return k
	}
	return prefix + "." + k
}

// leafKey returns the last named segment of a path so "a.b[0]" yields "b".
func leafKey(path string) string {
	p := path
	for strings.HasSuffix(p, "]") {
		i := strings.LastIndexByte(p, '[')
		if i < 0 {
			break
		}
		p = p[:i]
	}
	if i := strings.LastIndexByte(p, '.'); i >= 0 {
		return p[i+1:]
	}
	return p
}
