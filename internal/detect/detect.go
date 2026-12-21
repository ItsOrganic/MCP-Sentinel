// Package detect finds credentials in configuration values, request headers
// and tool-call arguments using a set of pluggable signatures.
package detect

import (
	"sort"
	"strings"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

// Finding is a credential located by a Detector. Secret holds the matched
// text and must never be printed; use Fingerprint and Hint instead.
type Finding struct {
	Detector string // signature name, e.g. "github-pat"
	Secret   string

	// marker is set when Secret is a redaction marker from a capture; it
	// carries the original secret's fingerprint and hint.
	marker *markerInfo
}

type markerInfo struct{ id, hint string }

// Fingerprint identifies the credential. For a redaction marker only the ID
// is known.
func (f Finding) Fingerprint() nhi.Fingerprint {
	if f.marker != nil {
		return nhi.Fingerprint{ID: f.marker.id}
	}
	return nhi.Of(f.Secret)
}

// Hint is the display-safe first-4/last-4 form.
func (f Finding) Hint() string {
	if f.marker != nil {
		return f.marker.hint
	}
	return nhi.Hint(f.Secret)
}

// IsMarker reports whether the finding is an already-redacted secret.
func (f Finding) IsMarker() bool { return f.marker != nil }

// Detector recognises one class of credential. key is the context the value
// was found under (env var name, header name, argument path) and may be empty.
type Detector interface {
	Name() string
	Detect(key, value string) []Finding
}

// Set runs several detectors in priority order. When matches overlap (one
// secret contains the other), the earlier, more specific detector wins.
type Set []Detector

// Detect returns non-overlapping findings for one key/value pair.
func (s Set) Detect(key, value string) []Finding {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	var out []Finding
	for _, d := range s {
		for _, f := range d.Detect(key, value) {
			if f.Secret != "" && !overlaps(f.Secret, out) {
				out = append(out, f)
			}
		}
	}
	return out
}

func overlaps(secret string, prior []Finding) bool {
	for _, p := range prior {
		if strings.Contains(p.Secret, secret) || strings.Contains(secret, p.Secret) {
			return true
		}
	}
	return false
}

// DetectMap runs the set over every entry of m in sorted key order and calls fn
// for each finding.
func (s Set) DetectMap(m map[string]string, fn func(key string, f Finding)) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, f := range s.Detect(k, m[k]) {
			fn(k, f)
		}
	}
}
