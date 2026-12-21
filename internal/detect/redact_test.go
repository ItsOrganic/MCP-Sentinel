package detect

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ItsOrganic/MCP-Sentinel/internal/nhi"
)

func TestMarkerRoundTripKeepsFingerprint(t *testing.T) {
	set := Default()
	red := set.RedactString("GITHUB_TOKEN", "token="+ghp)
	if strings.Contains(red, ghp) {
		t.Fatalf("not redacted: %q", red)
	}
	got := set.Detect("GITHUB_TOKEN", red)
	if len(got) != 1 || !got[0].IsMarker() || got[0].Fingerprint().ID != nhi.ID(ghp) || got[0].Hint() != nhi.Hint(ghp) {
		t.Fatalf("marker did not round-trip: %+v", got)
	}
	if again := set.RedactString("GITHUB_TOKEN", red); again != red {
		t.Fatalf("redaction is not idempotent:\n%q\n%q", red, again)
	}
}

func TestRedactJSON(t *testing.T) {
	var v any
	in := `{"params":[{"name":"token","value":"opaque-secret-99"},{"name":"title","value":"bug"}],"auth":"Bearer ` + ghp + `","n":3}`
	if err := json.Unmarshal([]byte(in), &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(Default().RedactJSON(v))
	s := string(out)
	if strings.Contains(s, ghp) || strings.Contains(s, "opaque-secret-99") {
		t.Fatalf("leak: %s", s)
	}
	for _, want := range []string{`"value":"bug"`, `"n":3`, nhi.Marker(ghp)} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %s", want, s)
		}
	}
}

func FuzzDetect(f *testing.F) {
	for _, s := range []string{ghp, "Bearer abcdefghijklmnop1234", "AKIA" + strings.Repeat("Z", 16), "xoxb-1-2", nhi.Marker(ghp), "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"} {
		f.Add("token", s)
	}
	f.Fuzz(func(t *testing.T, key, value string) {
		set := Default()
		for _, fd := range set.Detect(key, value) {
			if !strings.Contains(value, fd.Secret) && !strings.Contains(value, strings.Fields(fd.Secret + " x")[0]) {
				t.Fatalf("finding %q is not part of input %q", fd.Secret, value)
			}
		}
		red := set.RedactString(key, value)
		for _, fd := range set.Detect(key, red) {
			if !fd.IsMarker() {
				t.Fatalf("secret %q survived redaction of %q -> %q", fd.Secret, value, red)
			}
		}
	})
}

func FuzzLeafKey(f *testing.F) {
	for _, s := range []string{"a.b[0]", "[1][2]", "x.y.z", "", "]", "a[", "a.[0]."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if k := leafKey(path); !strings.Contains(path, k) {
			t.Fatalf("leafKey(%q) = %q not in path", path, k)
		}
	})
}

func TestNameValuePairsUseTheirName(t *testing.T) {
	var v any
	_ = json.Unmarshal([]byte(`{"attributes":[{"key":"handoff.token","value":{"stringValue":"opaque-secret-77"}}],"parameters":[{"name":"api_key","value":"opaque-secret-88"}]}`), &v)
	var paths []string
	Default().WalkJSON("", v, func(p string, f Finding) { paths = append(paths, p) })
	if strings.Join(paths, " ") != "attributes[0].handoff.token parameters[0].api_key" {
		t.Fatalf("paths: %v", paths)
	}
}
