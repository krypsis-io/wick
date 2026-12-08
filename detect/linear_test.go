package detect

import (
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// growthRatio returns how much slower run(8n) is than run(n), using the
// fastest of three runs at each size. Linear work gives about 8 and
// quadratic work about 64.
func growthRatio(n int, run func(n int)) float64 {
	fastest := func(size int) time.Duration {
		best := time.Duration(1<<63 - 1)
		for range 3 {
			start := time.Now()
			run(size)
			best = min(best, time.Since(start))
		}
		return max(best, time.Microsecond)
	}
	small := fastest(n)
	large := fastest(8 * n)
	return float64(large) / float64(small)
}

func randString(r *rand.Rand, alphabet []string, n int) string {
	var b strings.Builder
	for range n {
		b.WriteString(alphabet[r.Intn(len(alphabet))])
	}
	return b.String()
}

func randAlnum(r *rand.Rand, n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}

func TestEmailInContext_SameAsFullPrefixCheck(t *testing.T) {
	inContext := piiPatterns[0].InContext
	if piiPatterns[0].ID != "email" {
		t.Fatalf("piiPatterns[0] is %q, want email", piiPatterns[0].ID)
	}
	alphabet := []string{
		"@", ":", "/", "//", "://", ".", " ", "\t", "\v", "\n", "\r", "\f",
		"?", "#", "+", "-", "a", "b", "z", "K", "S", "0", "9", "\xe2", "\x80", "\xff",
		"K", "ſ", "é", "https", "postgres", "user", "pass",
	}
	r := rand.New(rand.NewSource(1))
	for range 5000 {
		s := randString(r, alphabet, r.Intn(24))
		for i := 0; i <= len(s); i++ {
			before := s[:i]
			if got, want := inContext(before, ""), !urlUserinfoPrefix.MatchString(before); got != want {
				t.Fatalf("InContext(%q) = %v, want %v", before, got, want)
			}
		}
	}
}

func TestEmail_LinearInLineLength(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(2))
	line := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(randAlnum(r, 6) + "@" + randAlnum(r, 6) + ".io ")
		}
		return b.String()
	}
	inputs := map[int]string{200: line(200), 1600: line(1600)}
	if ratio := growthRatio(200, func(n int) { d.Detect(inputs[n]) }); ratio > 32 {
		t.Errorf("8x more addresses on one line took %.0fx longer, want near 8x", ratio)
	}
}

// detectMultilineReference is DetectMultiline written with a full rescan of
// the input for each match.
func detectMultilineReference(d *Detector, input string) []Finding {
	lower := strings.ToLower(input)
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
		for _, match := range rule.Regex.FindAllStringSubmatchIndex(input, -1) {
			lineNum := strings.Count(input[:match[0]], "\n") + 1
			start := strings.LastIndex(input[:match[0]], "\n") + 1
			lineContext := input[start:]
			if nl := strings.Index(lineContext, "\n"); nl >= 0 {
				lineContext = lineContext[:nl]
			}
			if f, ok := resolveMatch(rule, input, lineContext, match, lineNum); ok {
				all = append(all, f)
			}
		}
	}
	return dedupeIdenticalSpans(d.filterAllowed(all))
}

// lineAllowRules are multiline rules. The secret group of "split-pair" can
// start on a later line than the match. "api-key-header" uses a header rule
// ID, so the replacement-marker check applies to it.
const lineAllowRules = `
[[rules]]
id = "split-pair"
regex = '''pair\s*=\s*([a-z0-9]+)\s+([a-z0-9]{4,})'''
secretGroup = 2

[[rules]]
id = "token-item"
regex = '''tok\s*=\s*([a-z0-9]{3,})'''

[[rules]]
id = "api-key-header"
regex = '''hdr\s*=\s*\[?([A-Za-z0-9_-]{3,})'''
`

// lineAllows are allowlists that target the line, the match and the secret,
// with and without stopwords. Rule files cannot produce line-target
// allowlists, so they are set on the compiled rules directly.
func lineAllows() map[string][]compiledAllow {
	re := regexp.MustCompile
	return map[string][]compiledAllow{
		"split-pair": {
			{RegexTarget: "line", Regexes: []*regexp.Regexp{re(`skip`), re(`#`)}, StopWords: []string{"zz"}},
			{RegexTarget: "line", Condition: "AND", Regexes: []*regexp.Regexp{re(`both`), re(`pair`)}},
		},
		"token-item": {
			{RegexTarget: "line", Regexes: []*regexp.Regexp{re(`(?i)no+pe`)}},
			{RegexTarget: "match", Regexes: []*regexp.Regexp{re(`tok = `)}},
			{StopWords: []string{"qq"}},
			{RegexTarget: "line", Condition: "AND", StopWords: []string{"xy"}},
		},
	}
}

func lineAllowDetector(t *testing.T, withEmbedded bool) *Detector {
	t.Helper()
	d := &Detector{}
	if withEmbedded {
		var err error
		if d, err = New(); err != nil {
			t.Fatal(err)
		}
	}
	extra, err := LoadSecretRulesFromBytes([]byte(lineAllowRules))
	if err != nil {
		t.Fatal(err)
	}
	allows := lineAllows()
	for i := range extra {
		if !extra[i].Multiline {
			t.Fatalf("rule %s is not multiline", extra[i].ID)
		}
		extra[i].Allowlists = allows[extra[i].ID]
	}
	d.secretRules = append(d.secretRules, extra...)
	return d
}

func TestDetectMultiline_SameAsFullRescan(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	pieces := []string{
		"\n", "\n", " ", "\t", "=", " = ", "pair", "tok", "skip", "#", "both",
		"nope", "zz", "qq", "xy", "token", "secret", "password", "key", ": ",
		"-----BEGIN RSA PRIVATE KEY-----\n", "\n-----END RSA PRIVATE KEY-----",
		"\"", "'", "hdr", "[", "]", "[API-KEY-HEADER-1]", "[TOKEN-ITEM:0a1b]",
	}
	randInput := func() string {
		var b strings.Builder
		for range r.Intn(30) {
			if r.Intn(3) == 0 {
				b.WriteString(randAlnum(r, 1+r.Intn(40)))
			} else {
				b.WriteString(pieces[r.Intn(len(pieces))])
			}
		}
		return b.String()
	}
	d := lineAllowDetector(t, false)
	for input, want := range map[string]int{
		"hdr = abcdef":             1,
		"hdr = [API-KEY-HEADER-1]": 0,
		"tok = abc9":               0,
		"tok=abc9":                 1,
		"tok=abc9 nooope":          0,
		"x\ntok=abc9 skip":         1,
		"x\npair=a1\nb2c3 skip":    1,
		"x\npair=a1 skip\nb2c3":    0,
		"pair=a1 b2zz":             0,
	} {
		if got := d.DetectMultiline(input); len(got) != want {
			t.Errorf("DetectMultiline(%q) = %+v, want %d findings", input, got, want)
		}
	}
	for _, tc := range []struct {
		withEmbedded bool
		runs         int
	}{{false, 20000}, {true, 300}} {
		d := lineAllowDetector(t, tc.withEmbedded)
		var found, ruleHits int
		for range tc.runs {
			input := randInput()
			got, want := d.DetectMultiline(input), detectMultilineReference(d, input)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("DetectMultiline(%q)\n got  %+v\n want %+v", input, got, want)
			}
			found += len(got)
			if strings.Contains(input, "tok") || strings.Contains(input, "pair") || strings.Contains(input, "hdr") {
				ruleHits++
			}
		}
		if found == 0 || ruleHits == 0 {
			t.Fatalf("random inputs produced %d findings and %d rule hits", found, ruleHits)
		}
	}
}

func TestDetectMultiline_LinearInLineLength(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	d := lineAllowDetector(t, false)
	r := rand.New(rand.NewSource(4))
	line := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString("tok=" + strings.ToLower(randAlnum(r, 24)) + " ")
		}
		return b.String()
	}
	inputs := map[int]string{1000: line(1000), 8000: line(8000)}
	if ratio := growthRatio(1000, func(n int) { d.DetectMultiline(inputs[n]) }); ratio > 32 {
		t.Errorf("8x more matches on one line took %.0fx longer, want near 8x", ratio)
	}
}
