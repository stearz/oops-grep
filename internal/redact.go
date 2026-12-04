package internal

import (
	"fmt"
	"slices"
	"strings"
)

// A mask never copies bytes from a credential, even for one-character values.
func mask(r rule, value string) string {
	if r != cert {
		for _, prefix := range []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", r.prefix} {
			if prefix != "" && len(value) > len(prefix) && strings.HasPrefix(value, prefix) {
				return prefix + "****"
			}
		}
	}
	return "****"
}

// Scrub every recognized value (including those from other files) from free-form
// report metadata, then quote controls. Values are not retained in the report.
func scrubber(values map[string]struct{}) func(string) string {
	keys := make([]string, 0, len(values))
	for value := range values {
		keys = append(keys, value)
	}
	slices.SortFunc(keys, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]string, 0, 2*len(keys))
	for _, value := range keys {
		pairs = append(pairs, value, "[redacted]")
	}
	redact := strings.NewReplacer(pairs...)
	return func(s string) string {
		for _, sig := range signatures {
			s = sig.re.ReplaceAllString(s, "[redacted]")
		}
		s = redact.Replace(s)
		quoted := fmt.Sprintf("%+q", s)
		return quoted[1 : len(quoted)-1]
	}
}
