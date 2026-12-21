package detect

import (
	"regexp"
	"strings"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

// Regex is a Detector backed by a regular expression. If the expression has a
// capture group, group 1 is the secret; otherwise the whole match is.
//
// Keywords are literals every match contains. When set, the expression only
// runs on values containing one of them (FoldKeywords: ignoring ASCII case),
// which skips the regex engine for nearly all text: Go cannot use its own
// literal-prefix scan on expressions that start with \b.
type Regex struct {
	ID           string
	Re           *regexp.Regexp
	Keywords     []string
	FoldKeywords bool // keywords are lower case and match case-insensitively
}

func (r Regex) Name() string { return r.ID }

func (r Regex) Detect(_, value string) []Finding {
	if !r.mayMatch(value) {
		return nil
	}
	var out []Finding
	for _, m := range r.Re.FindAllStringSubmatch(value, -1) {
		secret := m[0]
		if len(m) > 1 && m[1] != "" {
			secret = m[1]
		}
		out = append(out, Finding{Detector: r.ID, Secret: secret})
	}
	return out
}

func (r Regex) mayMatch(value string) bool {
	if len(r.Keywords) == 0 {
		return true
	}
	for _, k := range r.Keywords {
		if r.FoldKeywords && containsFoldASCII(value, k) || !r.FoldKeywords && strings.Contains(value, k) {
			return true
		}
	}
	return false
}

// containsFoldASCII reports whether s contains lower (an ASCII lower-case
// keyword) in any letter case.
func containsFoldASCII(s, lower string) bool {
	first := lower[0]
	either := string([]byte{first, first - 'a' + 'A'})
	for i := 0; i+len(lower) <= len(s); {
		j := strings.IndexAny(s[i:], either)
		if j < 0 || i+j+len(lower) > len(s) {
			return false
		}
		if strings.EqualFold(s[i+j:i+j+len(lower)], lower) {
			return true
		}
		i += j + 1
	}
	return false
}

// Signatures are the built-in high-confidence credential formats.
var Signatures = []Detector{
	Regex{"private-key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----`), []string{"PRIVATE KEY-----"}, false},
	Regex{"github-pat", regexp.MustCompile(`\b(github_pat_[A-Za-z0-9_]{60,}|gh[pousr]_[A-Za-z0-9]{36,})\b`), []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, false},
	Regex{"gitlab-pat", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`), []string{"glpat-"}, false},
	Regex{"anthropic-key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`), []string{"sk-ant-"}, false},
	Regex{"openai-key", regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}`), []string{"sk-"}, false},
	Regex{"aws-access-key-id", regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), []string{"AKIA", "ASIA"}, false},
	Regex{"slack-token", regexp.MustCompile(`\b(?:xox[abposr]|xapp|xwfp)-[A-Za-z0-9\-]{10,}`), []string{"xox", "xapp-", "xwfp-"}, false},
	Regex{"notion-token", regexp.MustCompile(`\b(?:ntn|secret)_[A-Za-z0-9]{40,}\b`), []string{"ntn_", "secret_"}, false},
	Regex{"stripe-key", regexp.MustCompile(`\b(?:[rs]k_live|sk_org)_[A-Za-z0-9]{20,}\b`), []string{"k_live_", "sk_org_"}, false},
	Regex{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), []string{"AIza"}, false},
	Regex{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`), []string{"eyJ"}, false},
	Regex{"bearer-token", regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{16,}=*)`), []string{"bearer"}, true},
}

// Keyed flags values whose key names a credential (FOO_TOKEN, X-Api-Key,
// password, ...). It is the low-confidence fallback for opaque secrets.
type Keyed struct{ MinLen int }

var credentialKey = regexp.MustCompile(`(?i)(token|secret|passw(or)?d|api[_\-]?key|access[_\-]?key|private[_\-]?key|credential|authorization|(^|[_\-.])auth($|[_\-.]))`)

func (Keyed) Name() string { return "keyed-secret" }

func (k Keyed) Detect(key, value string) []Finding {
	v := strings.TrimSpace(value)
	if !credentialKey.MatchString(key) || len(v) < k.MinLen || isPlaceholder(v) || isNumeric(v) || isPath(v) {
		return nil
	}
	// "Bearer <tok>" style header values: fingerprint the token itself.
	if f := strings.Fields(v); len(f) == 2 && len(f[1]) >= k.MinLen {
		v = f[1]
	}
	return []Finding{{Detector: k.Name(), Secret: v}}
}

// isPlaceholder recognises references rather than literal secrets: ${VAR},
// $VAR, {{ var }}, <your-token>, and env-var indirection like "env:FOO".
func isPlaceholder(v string) bool {
	switch {
	case strings.HasPrefix(v, "$"), strings.HasPrefix(v, "{{"), strings.HasPrefix(v, "<"),
		strings.HasPrefix(v, "env:"), strings.Contains(v, "${"):
		return true
	}
	lv := strings.ToLower(v)
	for _, p := range []string{"changeme", "your", "xxxx", "example", "placeholder", "redacted"} {
		if strings.Contains(lv, p) {
			return true
		}
	}
	return false
}

// isPath skips file and socket paths such as SSH_AUTH_SOCK=/run/user/1/agent.
func isPath(v string) bool {
	return strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "./")
}

// isNumeric skips counters such as "max_tokens": 100000000.
func isNumeric(v string) bool {
	return strings.Trim(v, "0123456789.") == ""
}

// Marker recognises redaction markers written by nhi.Marker, so redacted
// captures resolve to the same NHIs as the raw data they came from.
type Marker struct{}

var markerRe = regexp.MustCompile(regexp.QuoteMeta(nhi.MarkerPrefix) + `([0-9a-f]{12}) ([^\]\s]*)\]`)

func (Marker) Name() string { return "redacted" }

func (m Marker) Detect(_, value string) []Finding {
	var out []Finding
	for _, g := range markerRe.FindAllStringSubmatch(value, -1) {
		out = append(out, Finding{Detector: m.Name(), Secret: g[0], marker: &markerInfo{id: g[1], hint: g[2]}})
	}
	return out
}

// Default returns the standard detector set: redaction markers first (so a
// keyed match never re-fingerprints a marker), then specific signatures, then
// the keyed fallback.
func Default() Set {
	s := make(Set, 0, len(Signatures)+2)
	s = append(s, Marker{})
	s = append(s, Signatures...)
	return append(s, Keyed{MinLen: 8})
}
