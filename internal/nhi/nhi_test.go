package nhi

import (
	"strings"
	"testing"
)

func TestOfIsStableAndTrimmed(t *testing.T) {
	a, b := Of("secret-value-123"), Of("  secret-value-123\n")
	if a != b {
		t.Fatalf("whitespace changed fingerprint: %v vs %v", a, b)
	}
	if len(a.SHA256) != 64 || len(a.ID) != IDLen || !strings.HasPrefix(a.SHA256, a.ID) {
		t.Fatalf("unexpected fingerprint shape: %+v", a)
	}
	if Of("other").ID == a.ID {
		t.Fatal("different secrets share an ID")
	}
}

func TestHint(t *testing.T) {
	tests := []struct{ in, want string }{
		{"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_…6789"},
		{"exactly-16-chars", "exac…hars"},
		{"fifteen-chars-x", "****"},
		{"", "****"},
		{"[]  middle-part-here ]x]", "????…??x?"},
	}
	for _, tt := range tests {
		got := Hint(tt.in)
		if got != tt.want {
			t.Errorf("Hint(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestMarker(t *testing.T) {
	s := "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	m := Marker(s)
	if m != MarkerPrefix+ID(s)+" ghp_…6789]" || strings.Contains(m, s) {
		t.Fatalf("Marker = %q", m)
	}
}

func FuzzHintNeverRevealsSecret(f *testing.F) {
	for _, s := range []string{"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "short", "", "exactly-16-chars"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		h := Hint(s)
		trimmed := strings.TrimSpace(s)
		if len(trimmed) > 8 && strings.Contains(h, trimmed) {
			t.Fatalf("Hint(%q) = %q reveals the secret", s, h)
		}
		if strings.ContainsAny(h, "[] ") {
			t.Fatalf("Hint(%q) = %q would break a marker", s, h)
		}
	})
}
