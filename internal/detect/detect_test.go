package detect

import (
	"strings"
	"testing"
)

var ghp = "ghp_" + strings.Repeat("A1b2", 9)

func TestSignatures(t *testing.T) {
	tests := []struct {
		key, value, want string
	}{
		{"GITHUB_TOKEN", ghp, "github-pat"},
		{"", "AKIA" + strings.Repeat("Z", 16), "aws-access-key-id"},
		{"", "sk-ant-api03-" + strings.Repeat("x", 30), "anthropic-key"},
		{"", "xoxb-1234567890-abcdefghij", "slack-token"},
		{"", "xapp-1-A0123456789-abcdefghij", "slack-token"},
		{"", "ntn_" + strings.Repeat("n0t1", 11), "notion-token"},
		{"", "secret_" + strings.Repeat("N0t1", 11), "notion-token"},
		{"Authorization", "Bearer abcdefghijklmnop1234", "bearer-token"},
		{"DB_PASSWORD", "hunter2hunter2", "keyed-secret"},
		{"X-Auth", "opaque-auth-value", "keyed-secret"},
		{"auth.token", "opaque-auth-value", "keyed-secret"},
		{"", "authorization: BEARER abcdefghijklmnop1234", "bearer-token"}, // keyword prefilter ignores case
		{"", "Authorization: bEaReR abcdefghijklmnop1234", "bearer-token"},
		{"", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbg==\n-----END OPENSSH PRIVATE KEY-----", "private-key"},
		{"", "AIza" + strings.Repeat("S", 35), "google-api-key"},
		{"", "glpat-" + strings.Repeat("g", 20), "gitlab-pat"},
		{"", "sk_live_" + strings.Repeat("s", 24), "stripe-key"},
		{"", "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4", "jwt"},
	}
	for _, tt := range tests {
		t.Run(tt.want+"/"+tt.key+"/"+tt.value[:min(len(tt.value), 12)], func(t *testing.T) {
			got := Default().Detect(tt.key, tt.value)
			if len(got) != 1 || got[0].Detector != tt.want {
				t.Errorf("Detect(%q,%q) = %+v, want one %s", tt.key, tt.value, got, tt.want)
			}
		})
	}
}

func TestSpecificBeatsGenericAndOverlapIsDeduped(t *testing.T) {
	got := Default().Detect("Authorization", "Bearer "+ghp)
	if len(got) != 1 || got[0].Detector != "github-pat" || got[0].Secret != ghp {
		t.Fatalf("got %+v", got)
	}
	got = Default().Detect("", "sk-ant-api03-"+strings.Repeat("y", 30))
	if len(got) != 1 || got[0].Detector != "anthropic-key" {
		t.Fatalf("anthropic key should not also match openai: %+v", got)
	}
}

func TestIgnoresPlaceholdersAndNonSecrets(t *testing.T) {
	tests := []struct{ name, key, value string }{
		{"env reference", "GITHUB_TOKEN", "${GITHUB_TOKEN}"},
		{"angle placeholder", "API_KEY", "<your-api-key>"},
		{"changeme", "API_KEY", "changeme-please"},
		{"numeric counter", "max_tokens", "100000000"},
		{"non-credential key", "LOG_LEVEL", "debug-verbose-mode"},
		{"too short", "TOKEN", "short"},
		{"socket path", "SSH_AUTH_SOCK", "/run/user/1000/ssh-agent.sock"},
		{"auth substring only", "XAUTHORITY", "xauthority-file"},
		{"task- is not sk-", "", "subtask-abcdefghijklmnopqrstuvwxyz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Default().Detect(tt.key, tt.value); len(got) != 0 {
				t.Errorf("Detect(%q,%q) = %+v, want none", tt.key, tt.value, got)
			}
		})
	}
}

func TestDetectArgv(t *testing.T) {
	var locs []string
	Default().DetectArgv([]string{"--token", "s3cr3t-value-x", "--api-key=another-secret-1", "-y", ghp}, func(loc string, f Finding) {
		locs = append(locs, loc+"="+f.Detector)
	})
	want := "arg[1]=keyed-secret arg[2]=keyed-secret arg[4]=github-pat"
	if strings.Join(locs, " ") != want {
		t.Fatalf("got %v, want %s", locs, want)
	}
}

func TestWalkJSON(t *testing.T) {
	v := map[string]any{
		"repo":    "acme/web",
		"auth":    map[string]any{"token": "opaque-secret-99"},
		"headers": []any{ghp},
	}
	var paths []string
	Default().WalkJSON("", v, func(p string, f Finding) { paths = append(paths, p+"="+f.Detector) })
	if strings.Join(paths, " ") != "auth.token=keyed-secret headers[0]=github-pat" {
		t.Fatalf("got %v", paths)
	}
}

func TestLeafKey(t *testing.T) {
	for in, want := range map[string]string{"a.b[0]": "b", "token": "token", "x.y.z": "z", "[1][2]": "", "": ""} {
		if got := leafKey(in); got != want {
			t.Errorf("leafKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// FuzzKeywordPrefilter: the keyword prefilter never changes what a signature
// finds; it only skips values the expression cannot match.
func FuzzKeywordPrefilter(f *testing.F) {
	for _, s := range []string{"Authorization: BeArEr abcdefghijklmnopqrstu", "ghp_" + strings.Repeat("a", 36),
		"x AKIAABCDEFGHIJKLMNOP y", "eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl", "sk-ant-" + strings.Repeat("b", 24), "bearer"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		for _, d := range Signatures {
			r := d.(Regex)
			with := len(r.Detect("", v))
			r.Keywords = nil
			if without := len(r.Detect("", v)); with != without {
				t.Fatalf("%s: prefilter changed findings %d -> %d for %q", r.ID, without, with, v)
			}
		}
	})
}
