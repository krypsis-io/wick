package format

import (
	"strings"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

// ProcessEnv parses KEY=VALUE lines, redacting only the VALUE portion. A
// line with a finding outside the value is redacted as a whole.
func ProcessEnv(input string, detector *detect.Detector, replacer redact.Replacer) (string, []detect.Finding) {
	lines := strings.Split(input, "\n")
	var allFindings []detect.Finding
	result := make([]string, len(lines))

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			result[i] = line
			continue
		}

		eqIdx := strings.Index(line, "=")
		if eqIdx < 0 {
			result[i] = line
			continue
		}

		key := line[:eqIdx+1] // includes "="
		value := line[eqIdx+1:]

		// Strip surrounding quotes for detection, but preserve them.
		stripped, prefix, suffix := stripQuotes(value)

		// Detect against the full line so keyword-based rules (e.g.,
		// aws_secret_access_key) can see the key name for pre-filtering.
		// Then filter findings to only those within the value portion.
		valueStart := len(key) + len(prefix)
		valueEnd := valueStart + len(stripped)
		allFound := detector.Detect(line)
		var found, quoted []detect.Finding
		outside := false
		for _, f := range allFound {
			switch {
			case f.Start < len(key):
				outside = true
			case f.Start >= valueStart && f.End <= valueEnd:
				// Shift offsets to be relative to stripped value.
				f.Start -= valueStart
				f.End -= valueStart
				found = append(found, f)
			default:
				// The match includes a quote around the value.
				f.Start = max(f.Start, valueStart) - valueStart
				f.End = min(f.End, valueEnd) - valueStart
				if f.Start < f.End {
					f.Value = stripped[f.Start:f.End]
					quoted = append(quoted, f)
				}
			}
		}
		for _, q := range quoted {
			if !overlapsAny(found, q) {
				found = append(found, q)
			}
		}

		if outside {
			for j := range allFound {
				allFound[j].Line = i + 1
			}
			result[i] = redact.Redact(line, allFound, replacer)
			allFindings = append(allFindings, allFound...)
			continue
		}

		if len(found) > 0 {
			// Redact using offsets relative to stripped value.
			redacted := redact.Redact(stripped, found, replacer)
			result[i] = key + prefix + redacted + suffix
			// Adjust finding offsets for output (relative to full line).
			for j := range found {
				found[j].Start += valueStart
				found[j].End += valueStart
				found[j].Line = i + 1
			}
			allFindings = append(allFindings, found...)
		} else {
			result[i] = line
		}
	}
	return strings.Join(result, "\n"), allFindings
}

func stripQuotes(s string) (stripped, prefix, suffix string) {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') ||
			(s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1], s[:1], s[len(s)-1:]
		}
	}
	return s, "", ""
}

func overlapsAny(fs []detect.Finding, f detect.Finding) bool {
	for _, k := range fs {
		if f.Start < k.End && k.Start < f.End {
			return true
		}
	}
	return false
}
