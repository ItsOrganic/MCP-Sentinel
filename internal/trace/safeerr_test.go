package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// secretish is synthetic: the shape of an AWS key id, made of the alphabet.
const secretish = "AKIAABCDEFGHIJKLMNOP"

func TestSafeErrorNeverEchoesValues(t *testing.T) {
	var ts struct {
		TS time.Time `json:"ts"`
	}
	timeErr := json.Unmarshal([]byte(`{"ts":"`+secretish+`"}`), &ts)
	_, parseErr := ParseTime(secretish)
	var custom Time
	customErr := custom.UnmarshalJSON([]byte(`"` + secretish + `"`))
	cases := []struct {
		name string
		err  error
	}{
		{"time.Time field", timeErr},
		{"ParseTime", parseErr},
		{"trace.Time field", customErr},
		{"quoted in a wrapped error", fmt.Errorf("adapter: %w", fmt.Errorf("bad value %q", secretish))},
		{"invalid kind", Event{Source: "x", Kind: secretish}.Validate()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("expected an error")
			}
			if got := SafeError(tc.err); strings.Contains(got, secretish) {
				t.Fatalf("SafeError echoed the value: %s", got)
			}
		})
	}
	if SafeError(nil) != "" {
		t.Fatal("SafeError(nil) should be empty")
	}
	if got := SafeError(errors.New("missing ts")); got != "missing ts" {
		t.Fatalf("plain message changed: %q", got)
	}
}

// TestMalformedRecordWarningIsRedacted feeds records whose fields hold a
// secret-shaped value in places that fail to decode, and checks the
// "skipping malformed record" warnings never contain it, in sequential and
// parallel decode modes.
func TestMalformedRecordWarningIsRedacted(t *testing.T) {
	input := strings.Join([]string{
		`{"ts":"` + secretish + `","source":"x"}`,
		`{"ts":123,"session":"` + secretish + `"}`,
		`{"broken": "` + secretish + `"`,
		`not json ` + secretish,
	}, "\n") + "\n"
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("decode-workers=%d", workers), func(t *testing.T) {
			var logs bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logs, nil))
			ctx := WithDecodeWorkers(context.Background(), workers)
			err := EachJSONLine(ctx, strings.NewReader(input), log, "test", func(Event) {})
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(logs.String(), "skipping malformed record"); n != 4 {
				t.Fatalf("want 4 warnings, got %d:\n%s", n, logs.String())
			}
			if strings.Contains(logs.String(), secretish) {
				t.Fatalf("warning echoed the value:\n%s", logs.String())
			}
		})
	}
}
