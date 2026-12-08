package detect

import "regexp"

// headerList describes a header rule that can have a list value, such as
// Authorization: ["Bearer a", "Bearer b"]. The rule regex finds only the
// element that follows the header name.
type headerList struct {
	ruleID string
	// open matches up to the first element. Group 1 is its opening quote.
	open *regexp.Regexp
	// name is put before a later element so that the rule regex applies to it.
	name string
}

var headerLists = []headerList{
	{
		ruleID: "authorization-header",
		open:   regexp.MustCompile(`(?i)\b(?:proxy-)?authorization\\?["']?[ \t]{0,3}(?:=>|:=|=|:)[ \t]{0,32}\[[ \t]*(\\?["'])`),
		name:   "authorization: ",
	},
	{
		ruleID: "api-key-header",
		open:   regexp.MustCompile(`(?i)\b(?:api-?key|api-?token|auth-?token|access-?token|private-token|session-token|security-token|subscription-key|vault-token|consul-token|nomad-token)\\?["']?[ \t]{0,3}(?:=>|:=|=|:)[ \t]{0,32}\[[ \t]*(\\?["'])`),
		name:   "api-key: ",
	},
}

// matchHeaderLists returns the findings in the second and later elements of
// header list values on line.
func (d *Detector) matchHeaderLists(line string, lineNum int) []Finding {
	var findings []Finding
	for _, h := range headerLists {
		var rule *SecretRule
		for i := range d.secretRules {
			if d.secretRules[i].ID == h.ruleID {
				rule = &d.secretRules[i]
				break
			}
		}
		if rule == nil {
			continue
		}
		seen := make(map[int]bool)
		for _, loc := range h.open.FindAllStringSubmatchIndex(line, -1) {
			end := newHeaderEnd(line[loc[2]:loc[3]])
			_, stop := end.next(line, loc[1], sepNone)
			for stop < len(line) {
				var p int
				if p, end = nextElement(line, stop, end); p < 0 || seen[p] {
					break
				}
				seen[p] = true
				_, stop = end.next(line, p, sepNone)
				text := h.name + line[p:stop]
				match := rule.Regex.FindStringSubmatchIndex(text)
				if match == nil {
					continue
				}
				f, ok := resolveMatch(rule, text, line, match, lineNum)
				if !ok || f.Start < len(h.name) {
					continue
				}
				f.Start += p - len(h.name)
				f.End += p - len(h.name)
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// isHeaderMarker reports whether a header rule matched the inside of one of
// wick's replacement markers. A second replacement of the marker would stop
// Rehydrate from restoring the value.
func isHeaderMarker(ruleID, text string, start, end int) bool {
	if ruleID != "authorization-header" && ruleID != "api-key-header" {
		return false
	}
	return start > 0 && end < len(text) && text[start-1] == '[' && text[end] == ']' &&
		replacementMarker.MatchString(text[start-1:end+1])
}
