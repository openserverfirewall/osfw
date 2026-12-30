package logs

import (
	"encoding/json"
	"regexp"
)

// reBaseJA4 validates ONLY the BSD-3-Clause base JA4 client TLS fingerprint format
// (36 chars: a_b_c). Extended FoxIO-licensed variants (JA4H/JA4T/JA4S) are intentionally excluded.
var reBaseJA4 = regexp.MustCompile(`^[tq][0-9]{2}[di][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// ValidateJA4 reports whether s matches the base 36-character JA4 fingerprint format.
func ValidateJA4(s string) bool {
	return len(s) == 36 && reBaseJA4.MatchString(s)
}

// ExtractJA4FromJSON extracts and validates a base JA4 string from a reverse-proxy JSON log line.
func ExtractJA4FromJSON(line []byte) string {
	var rec struct {
		JA4 string `json:"ja4"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return ""
	}
	if ValidateJA4(rec.JA4) {
		return rec.JA4
	}
	return ""
}
