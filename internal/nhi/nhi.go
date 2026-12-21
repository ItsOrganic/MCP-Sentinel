// Package nhi provides identity primitives for non-human identities (NHIs):
// stable SHA-256 fingerprints, display hints and redaction markers. Raw secret
// values must never leave this package in any printable form other than Hint
// or Marker.
package nhi

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// IDLen is the number of hex characters of the SHA-256 digest used as the
// short NHI identifier in events, edges and reports.
const IDLen = 12

// hintMin is the shortest secret for which first-4/last-4 is shown; shorter
// secrets would be mostly revealed by the hint.
const hintMin = 16

// Fingerprint identifies a secret without revealing it.
type Fingerprint struct {
	ID     string `json:"nhi"`              // short identifier (first IDLen hex chars)
	SHA256 string `json:"sha256,omitempty"` // full hex digest, the deduplication key
}

// Of fingerprints a secret value. Surrounding whitespace is ignored so that the
// same credential copied into different configs deduplicates.
func Of(secret string) Fingerprint {
	sum := sha256.Sum256([]byte(strings.TrimSpace(secret)))
	full := hex.EncodeToString(sum[:])
	return Fingerprint{ID: full[:IDLen], SHA256: full}
}

// ID is a convenience for Of(secret).ID.
func ID(secret string) string { return Of(secret).ID }

// Hint returns the first 4 and last 4 characters ("ghp_…a9Zq"), or "****" for
// secrets too short for that to be safe.
func Hint(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) < hintMin {
		return "****"
	}
	return sanitize(s[:4]) + "…" + sanitize(s[len(s)-4:])
}

// sanitize keeps hints parseable inside a Marker.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ']' || r == '[' || r == ' ' || r < 0x20 {
			return '?'
		}
		return r
	}, s)
}

// MarkerPrefix starts every redaction marker.
const MarkerPrefix = "[REDACTED nhi:"

// Marker is the replacement written into captures in place of a secret. It
// keeps the fingerprint so redacted captures resolve to the same NHI.
func Marker(secret string) string {
	return MarkerPrefix + ID(secret) + " " + Hint(secret) + "]"
}
