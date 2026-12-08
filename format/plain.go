package format

import (
	"sort"
	"strings"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

// ProcessPlain detects and redacts secrets/PII line by line.
func ProcessPlain(input string, detector *detect.Detector, replacer redact.Replacer) (string, []detect.Finding) {
	var allFindings []detect.Finding

	// First pass: multiline rules against the full input (e.g. PEM private key blocks).
	// These are applied before line-by-line processing so their byte offsets remain valid.
	working, multiFindings := redactMultiline(input, detector, replacer)
	allFindings = append(allFindings, multiFindings...)

	// Second pass: line-by-line detection on the (possibly pre-redacted) working buffer.
	// Line numbers here reflect working, not the original input — multiline redactions
	// may have collapsed multiple source lines into one replacement, shifting subsequent
	// line numbers. Overlapping detections with the first pass are expected to be absent
	// since multiline regions are already replaced in working.
	lines := strings.Split(working, "\n")
	result := make([]string, len(lines))
	for i, line := range lines {
		findings := detector.Detect(line)
		for j := range findings {
			findings[j].Line = i + 1
		}
		allFindings = append(allFindings, findings...)
		result[i] = redact.Redact(line, findings, replacer)
	}

	return strings.Join(result, "\n"), allFindings
}

// redactMultiline runs the multiline rules (e.g. PEM private key blocks)
// against the whole of input and redacts their matches. The returned findings
// use the same per-line coordinates as Detect: Start is relative to the start
// of the finding's line, and End is the end of the match, clamped to the end
// of that line when the match spans several lines.
func redactMultiline(input string, detector *detect.Detector, replacer redact.Replacer) (string, []detect.Finding) {
	found := detector.DetectMultiline(input)
	if len(found) == 0 {
		return input, nil
	}
	working := redact.Redact(input, found, replacer)
	toLineOffsets(input, found)
	return working, found
}

// toLineOffsets converts findings from DetectMultiline on input to per-line
// coordinates in place.
func toLineOffsets(input string, found []detect.Finding) {
	var newlines []int
	for i := range len(input) {
		if input[i] == '\n' {
			newlines = append(newlines, i)
		}
	}
	for i, f := range found {
		// Start is relative to line f.Line, which holds the start of the
		// match. End is clamped to the line that holds the secret, which a
		// capture group can put on a later line.
		lineStart := 0
		if f.Line > 1 {
			lineStart = len(input)
			if f.Line-2 < len(newlines) {
				lineStart = newlines[f.Line-2] + 1
			}
		}
		absStart, absEnd := f.Start, f.End
		lineEnd := len(input)
		if n := sort.SearchInts(newlines, absStart); n < len(newlines) {
			lineEnd = newlines[n]
		}
		f.Start = absStart - lineStart
		f.End = min(absEnd, lineEnd) - lineStart
		found[i] = f
	}
}
