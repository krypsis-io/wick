// Package detect provides secret, PII, and custom pattern detection.
package detect

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Detector orchestrates secret, PII, and custom pattern detection.
type Detector struct {
	secretRules    []SecretRule
	customPatterns []compiledCustom
	allowlist      []compiledAllowlistEntry
	disabled       map[string]bool
}

// embeddedRules parses and compiles the embedded rules once per process.
// Compiled rules are read-only after loading, so detectors share them.
var embeddedRules = sync.OnceValues(LoadSecretRules)

// New creates a Detector with the embedded Gitleaks patterns and built-in PII rules.
// The embedded rules are compiled on the first call and reused after that.
func New() (*Detector, error) {
	rules, err := embeddedRules()
	if err != nil {
		return nil, err
	}
	// DisableRules filters the slice in place, so each detector needs its own
	// copy of the slice. The rules in it stay shared.
	return &Detector{secretRules: slices.Clone(rules)}, nil
}

// AddRulesFile loads additional secret rules from a Gitleaks-compatible TOML
// file and appends them to the detector's existing rules.
func (d *Detector) AddRulesFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading rules file %q: %w", path, err)
	}
	extra, err := LoadSecretRulesFromBytes(data)
	if err != nil {
		return fmt.Errorf("parsing rules file %q: %w", path, err)
	}
	d.secretRules = append(d.secretRules, extra...)
	return nil
}

// DisableRules removes rules with the given IDs from the detector.
// Unknown IDs are silently ignored.
func (d *Detector) DisableRules(ids []string) {
	if len(ids) == 0 {
		return
	}
	disabled := make(map[string]bool, len(ids))
	for _, id := range ids {
		disabled[id] = true
	}
	kept := d.secretRules[:0]
	for _, r := range d.secretRules {
		if !disabled[r.ID] {
			kept = append(kept, r)
		}
	}
	d.secretRules = kept

	// Also track IDs of rules that are not regex rules (email, ipv4,
	// kubernetes-secret, cookie-header, ...).
	for id := range disabled {
		if d.disabled == nil {
			d.disabled = make(map[string]bool)
		}
		d.disabled[id] = true
	}
}

// SetCustomPatterns loads user-defined patterns into the detector.
func (d *Detector) SetCustomPatterns(patterns []CustomPattern) error {
	compiled, err := compileCustomPatterns(patterns)
	if err != nil {
		return err
	}
	d.customPatterns = compiled
	return nil
}

// Detect scans the input text and returns all findings.
// Input is processed line by line; use DetectMultiline for patterns that span lines.
func (d *Detector) Detect(input string) []Finding {
	lines := strings.Split(input, "\n")
	var all []Finding
	for i, line := range lines {
		lineNum := i + 1
		all = append(all, matchSecretRules(d.secretRules, line, lineNum)...)
		all = append(all, d.matchCookies(line, lineNum)...)
		all = append(all, d.matchHeaderLists(line, lineNum)...)
		all = append(all, matchPII(line, lineNum, d.disabled)...)
		all = append(all, matchCustom(d.customPatterns, line, lineNum)...)
	}
	return dedupeIdenticalSpans(d.filterAllowed(all))
}

// DetectMultiline runs only multiline-capable rules against the full unsplit input.
// Returned findings have Start/End as byte offsets within the full input string.
func (d *Detector) DetectMultiline(input string) []Finding {
	lower := strings.ToLower(input)
	var newlines []int
	for i := range len(input) {
		if input[i] == '\n' {
			newlines = append(newlines, i)
		}
	}
	var all []Finding
	for i := range d.secretRules {
		rule := &d.secretRules[i]
		if !rule.Multiline {
			continue
		}
		if len(rule.Keywords) > 0 {
			found := false
			for _, kw := range rule.Keywords {
				if strings.Contains(lower, kw) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		lineAllows, matchAllows := splitLineAllowlists(rule.Allowlists)
		cachedLineStart, cachedLineAllowed := -1, false
		matches := rule.Regex.FindAllStringSubmatchIndex(input, -1)
		for _, match := range matches {
			start, end, ok := secretSpan(rule, input, match)
			if !ok {
				continue
			}
			// Allowlists with RegexTarget == "line" see only the line that
			// holds the start of the match, not the full input.
			n := sort.SearchInts(newlines, match[0])
			lineStart, lineEnd := 0, len(input)
			if n > 0 {
				lineStart = newlines[n-1] + 1
			}
			if n < len(newlines) {
				lineEnd = newlines[n]
			}
			if lineStart != cachedLineStart {
				cachedLineStart = lineStart
				cachedLineAllowed = isAllowed(lineAllows, input[lineStart:lineEnd], "", "")
			}
			if cachedLineAllowed || isAllowed(matchAllows, "", input[match[0]:match[1]], input[start:end]) {
				continue
			}
			all = append(all, secretFinding(rule, input, start, end, n+1))
		}
	}
	return dedupeIdenticalSpans(d.filterAllowed(all))
}

// dedupeIdenticalSpans collapses findings that cover the exact same span into a
// single finding, so summaries and reports count redacted values, not the number
// of rules that happened to match them (e.g. a GitHub PAT matches both
// github-pat and the generic-api-key catch-all). The most specific finding wins:
// user-defined custom patterns first (their per-rule replacements must apply),
// then specific secret rules, then PII, with the generic-api-key catch-all
// always losing to a co-match. Ties keep the first finding in rule order.
func dedupeIdenticalSpans(findings []Finding) []Finding {
	if len(findings) < 2 {
		return findings
	}
	type spanKey struct{ line, start, end int }
	out := make([]Finding, 0, len(findings))
	idx := make(map[spanKey]int, len(findings))
	for _, f := range findings {
		k := spanKey{f.Line, f.Start, f.End}
		if i, ok := idx[k]; ok {
			if dedupePriority(f) < dedupePriority(out[i]) {
				out[i] = f
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, f)
	}
	return out
}

// dedupePriority orders findings on identical spans; lower wins.
func dedupePriority(f Finding) int {
	switch {
	case f.Category == "custom":
		return 0
	case f.RuleID == "generic-api-key":
		return 3
	case f.Category == "secret":
		return 1
	default: // pii
		return 2
	}
}

// splitLineAllowlists splits allows into the regex parts of allowlists with
// RegexTarget == "line" and everything else, so that the line part can be
// evaluated once per line. isAllowed ORs the regex part and the stopword part
// of each allowlist, so isAllowed(line) || isAllowed(rest) equals
// isAllowed(allows).
func splitLineAllowlists(allows []compiledAllow) (line, rest []compiledAllow) {
	for _, a := range allows {
		if a.RegexTarget != "line" {
			rest = append(rest, a)
			continue
		}
		lineOnly, stopOnly := a, a
		lineOnly.StopWords = nil
		stopOnly.Regexes = nil
		line = append(line, lineOnly)
		if len(stopOnly.StopWords) > 0 {
			rest = append(rest, stopOnly)
		}
	}
	return line, rest
}

// resolveMatch validates a regex submatch against entropy and allowlist rules and
// returns a Finding if the match is accepted.
//
// text is the string being matched and lineContext is passed to isAllowed for
// rules with RegexTarget == "line".
func resolveMatch(rule *SecretRule, text, lineContext string, match []int, lineNum int) (Finding, bool) {
	start, end, ok := secretSpan(rule, text, match)
	if !ok {
		return Finding{}, false
	}
	if isAllowed(rule.Allowlists, lineContext, text[match[0]:match[1]], text[start:end]) {
		return Finding{}, false
	}
	return secretFinding(rule, text, start, end, lineNum), true
}

// secretSpan returns the byte range of the secret in a regex submatch and
// reports whether it passes the rule's entropy and replacement-marker checks.
func secretSpan(rule *SecretRule, text string, match []int) (start, end int, ok bool) {
	// Mirror gitleaks: the secret is the configured secretGroup, or the first
	// non-empty capture group when secretGroup is unset, or the full match when
	// no capture group applies. Entropy and stopword checks run against the
	// secret, not the full match — otherwise key names like "password" in
	// `password=...` trip the rule's own stopword list.
	startIdx, endIdx := 0, 1
	if rule.SecretGroup > 0 {
		// A configured group that is out of range, unmatched, or empty is a
		// rule misconfiguration; gitleaks rejects the match rather than
		// falling back to the full match.
		si := rule.SecretGroup * 2
		if si+1 >= len(match) || match[si] < 0 || match[si] >= match[si+1] {
			return 0, 0, false
		}
		startIdx, endIdx = si, si+1
	} else {
		// When every capture group is empty, gitleaks keeps the full match as
		// the secret; do the same rather than dropping the finding.
		for gi := 2; gi+1 < len(match); gi += 2 {
			if match[gi] >= 0 && match[gi] < match[gi+1] {
				startIdx, endIdx = gi, gi+1
				break
			}
		}
	}
	start, end = match[startIdx], match[endIdx]
	if rule.Entropy > 0 && shannonEntropy(text[start:end]) < rule.Entropy {
		return 0, 0, false
	}
	if isHeaderMarker(rule.ID, text, start, end) {
		return 0, 0, false
	}
	return start, end, true
}

func secretFinding(rule *SecretRule, text string, start, end, lineNum int) Finding {
	return Finding{
		Category: "secret",
		RuleID:   rule.ID,
		Value:    text[start:end],
		Start:    start,
		End:      end,
		Line:     lineNum,
	}
}
