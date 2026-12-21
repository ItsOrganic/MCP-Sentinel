package trace

import (
	"errors"
	"regexp"
	"time"
)

// quoted matches a Go-quoted string ("..." with escapes), which is how
// strconv, time and fmt's %q echo input values inside error messages.
var quoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// SafeError renders err for logs and stderr without echoing input values.
// Decode errors can quote the offending field (time.ParseError does, and so
// does any %q in a custom UnmarshalJSON); that field may hold a secret, and a
// warning line must never print one. Timestamp errors become a fixed message
// and every quoted string in the rest is elided. encoding/json's own syntax and
// type errors name at most one character and a Go type, so they survive as is.
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	var pe *time.ParseError
	if errors.As(err, &pe) {
		return "invalid timestamp"
	}
	return quoted.ReplaceAllString(err.Error(), `"…"`)
}
