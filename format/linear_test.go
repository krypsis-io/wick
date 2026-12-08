package format

import (
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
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

func randUpperAlnum(r *rand.Rand, n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}

// multilineRules has a multiline rule whose secret group can start on a later
// line than the match.
const multilineRules = `
[[rules]]
id = "split-pair"
regex = '''pair\s*=\s*([a-z0-9]+)\s+([a-z0-9]{4,})'''
secretGroup = 2

[[rules]]
id = "token-item"
regex = '''tok\s*=\s*([a-z0-9]{3,})'''
`

func multilineDetector(t *testing.T) *detect.Detector {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.toml")
	if err := os.WriteFile(path, []byte(multilineRules), 0o600); err != nil {
		t.Fatal(err)
	}
	d := new(detect.Detector)
	if err := d.AddRulesFile(path); err != nil {
		t.Fatal(err)
	}
	return d
}

// toLineOffsetsReference is toLineOffsets written with a scan from the start
// of the input for each finding.
func toLineOffsetsReference(input string, found []detect.Finding) {
	for i, f := range found {
		lineStart := 0
		for l := 1; l < f.Line; l++ {
			nl := strings.Index(input[lineStart:], "\n")
			if nl < 0 {
				lineStart = len(input)
				break
			}
			lineStart += nl + 1
		}
		absStart, absEnd := f.Start, f.End
		lineEnd := len(input)
		if nl := strings.Index(input[absStart:], "\n"); nl >= 0 {
			lineEnd = absStart + nl
		}
		f.Start = absStart - lineStart
		f.End = min(absEnd, lineEnd) - lineStart
		found[i] = f
	}
}

func TestToLineOffsets_SameAsLineScan(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	pieces := []string{"\n", "\n", " ", "\t", "=", " = ", "pair", "tok", "ab", "x9"}
	var found int
	for _, d := range []*detect.Detector{multilineDetector(t), mustNew(t)} {
		for range 3000 {
			var b strings.Builder
			for range r.Intn(30) {
				b.WriteString(pieces[r.Intn(len(pieces))])
			}
			input := b.String()
			got := d.DetectMultiline(input)
			want := append([]detect.Finding(nil), got...)
			toLineOffsets(input, got)
			toLineOffsetsReference(input, want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("toLineOffsets(%q)\n got  %+v\n want %+v", input, got, want)
			}
			found += len(got)
		}
	}
	if found == 0 {
		t.Fatal("random inputs produced no findings")
	}
}

func TestToLineOffsets_LinearInFindingCount(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	d := multilineDetector(t)
	r := rand.New(rand.NewSource(6))
	inputs := map[int]string{}
	findings := map[int][]detect.Finding{}
	for _, n := range []int{2000, 16000} {
		var b strings.Builder
		for i := range n {
			sep := " "
			if i%2 == 0 {
				sep = "\n"
			}
			b.WriteString("tok=" + strings.ToLower(randUpperAlnum(r, 24)) + sep)
		}
		inputs[n] = b.String()
		findings[n] = d.DetectMultiline(inputs[n])
		if len(findings[n]) != n {
			t.Fatalf("got %d findings, want %d", len(findings[n]), n)
		}
	}
	if ratio := growthRatio(2000, func(n int) {
		toLineOffsets(inputs[n], append([]detect.Finding(nil), findings[n]...))
	}); ratio > 32 {
		t.Errorf("8x more findings took %.0fx longer, want near 8x", ratio)
	}
}

func foldMergeWidest(candidates []detect.Finding, line string) []detect.Finding {
	var kept []detect.Finding
	for _, f := range candidates {
		kept = mergeWidest(kept, f, line)
	}
	return kept
}

func TestMergeSet_SameAsMergeWidest(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	rules := []string{"aws-access-token", "generic-api-key", "email", "password-assignment"}
	for range 50000 {
		line := randUpperAlnum(r, 1+r.Intn(40))
		var candidates []detect.Finding
		for range 1 + r.Intn(30) {
			start := r.Intn(len(line))
			end := start + 1 + r.Intn(min(len(line)-start, 1+r.Intn(12)))
			candidates = append(candidates, detect.Finding{
				Category: []string{"secret", "pii", "custom"}[r.Intn(3)],
				RuleID:   rules[r.Intn(len(rules))],
				Value:    line[start:end],
				Start:    start,
				End:      end,
				Line:     1,
			})
		}
		got := mergeAllWidest(candidates, line, false)
		want := foldMergeWidest(candidates, line)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("line %q, candidates %+v\n got  %+v\n want %+v", line, candidates, got, want)
		}
		for _, rep := range []redact.Replacer{redact.Hash, nil} {
			gotTok, wantTok := redact.NewTokenizeReplacer(), redact.NewTokenizeReplacer()
			gotRep, wantRep := rep, rep
			if rep == nil {
				gotRep, wantRep = gotTok, wantTok
			}
			if g, w := redact.Redact(line, got, gotRep), redact.Redact(line, want, wantRep); g != w {
				t.Fatalf("Redact(%q) = %q, want %q", line, g, w)
			}
			if !reflect.DeepEqual(gotTok.Entries(), wantTok.Entries()) {
				t.Fatalf("token entries differ for %q", line)
			}
		}
	}
}

// redactInContextReference is redactInContext with a plain fold of
// mergeWidest over the candidate findings.
func redactInContextReference(contexts []detectContext, val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	val, changed := redactMultilineInto(val, d, replacer, findings)
	lines := strings.Split(val, "\n")
	for i, line := range lines {
		var found []detect.Finding
		if i == 0 {
			for _, c := range contexts {
				for _, f := range d.Detect(c.prefix + line + c.suffix) {
					if f.Start < len(c.prefix) || f.End > len(c.prefix)+len(line) {
						continue
					}
					f.Start -= len(c.prefix)
					f.End -= len(c.prefix)
					found = mergeWidest(found, f, line)
				}
			}
		} else {
			found = d.Detect(line)
		}
		if len(found) > 0 {
			for j := range found {
				found[j].Line = i + 1
			}
			*findings = append(*findings, found...)
			lines[i] = redact.Redact(line, found, replacer)
			changed = true
		}
	}
	if changed {
		return strings.Join(lines, "\n"), true
	}
	return val, false
}

func TestRedactInContext_SameAsMergeWidest(t *testing.T) {
	d := mustNew(t)
	if err := d.SetCustomPatterns([]detect.CustomPattern{
		{Name: "id-pair", Regex: `[A-Z0-9]{6}-[A-Z0-9]{6}`},
		{Name: "id-tail", Regex: `[A-Z0-9]{4}-[A-Z0-9]{10}`},
		{Name: "maybe-empty", Regex: `Q*`},
	}); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(8))
	keys := []string{"password", "token", "aws_secret_access_key", "api_key", "note", "user"}
	pieces := []string{" ", "-", "@", ".", "example.com", "pass", "=", ":", "\"", "AKIA", "\n"}
	for range 200 {
		var b strings.Builder
		for range 1 + r.Intn(12) {
			if r.Intn(2) == 0 {
				b.WriteString(randUpperAlnum(r, 1+r.Intn(24)))
			} else {
				b.WriteString(pieces[r.Intn(len(pieces))])
			}
		}
		val, key := b.String(), keys[r.Intn(len(keys))]
		contexts := keyContexts(key)
		contexts = append(contexts, detectContext{`{"name":"` + key + `","value":"`, `"`})

		gotTok, wantTok := redact.NewTokenizeReplacer(), redact.NewTokenizeReplacer()
		var gotF, wantF []detect.Finding
		got, _ := redactInContext(contexts, val, d, gotTok, &gotF)
		want, _ := redactInContextReference(contexts, val, d, wantTok, &wantF)
		if got != want || !reflect.DeepEqual(gotF, wantF) || !reflect.DeepEqual(gotTok.Entries(), wantTok.Entries()) {
			t.Fatalf("redactInContext(%q, %q)\n got  %q %+v\n want %q %+v", key, val, got, gotF, want, wantF)
		}
		got, _ = redactInContext(contexts, val, d, redact.Hash, new([]detect.Finding))
		want, _ = redactInContextReference(contexts, val, d, redact.Hash, new([]detect.Finding))
		if got != want {
			t.Fatalf("redactInContext(%q, %q) with Hash = %q, want %q", key, val, got, want)
		}
	}
}

func TestMergeAllWidest_LinearInFindingCount(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	r := rand.New(rand.NewSource(9))
	type input struct {
		line       string
		candidates []detect.Finding
	}
	inputs := map[int]input{}
	for _, n := range []int{2000, 16000} {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = "AKIA" + randUpperAlnum(r, 16)
		}
		candidates := make([]detect.Finding, 0, 2*n)
		for i := range ids {
			start := 21 * i
			f := detect.Finding{Category: "secret", RuleID: "aws-access-token", Value: ids[i], Start: start, End: start + 20, Line: 1}
			candidates = append(candidates, f)
			f.Start, f.End, f.Value = start+4, start+20, ids[i][4:]
			candidates = append(candidates, f)
		}
		inputs[n] = input{strings.Join(ids, " "), candidates}
	}
	if ratio := growthRatio(2000, func(n int) {
		mergeAllWidest(inputs[n].candidates, inputs[n].line, false)
	}); ratio > 32 {
		t.Errorf("8x more findings in one value took %.0fx longer, want near 8x", ratio)
	}
}

func mustNew(t *testing.T) *detect.Detector {
	t.Helper()
	d, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	return d
}
