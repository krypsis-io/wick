package format

import (
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

// redactString detects and redacts secrets/PII in a string value line by line,
// so that multi-line strings have correct byte offsets for redaction.
func redactString(val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	val, changed := redactMultilineInto(val, d, replacer, findings)
	lines := strings.Split(val, "\n")
	for i, line := range lines {
		found := d.Detect(line)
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

// redactMultilineInto runs the multiline rules over a whole string value
// before it is split into lines, so a PEM block stored as a YAML block scalar,
// a JSON string, or an escaped JSON document inside a string (such as
// kubectl's last-applied-configuration annotation) is still caught. The
// line-by-line pass that follows sees the already-redacted value.
func redactMultilineInto(val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	red, found := redactMultiline(val, d, replacer)
	if len(found) == 0 {
		return val, false
	}
	*findings = append(*findings, found...)
	return red, true
}

// detectContext is synthetic text placed around a value so that rules which
// need the key name (or the surrounding quotes) can match. Only matches that
// fall entirely within the value are kept.
type detectContext struct{ prefix, suffix string }

// keyContexts returns the contexts for a value under key. The parser has
// already stripped the value's quotes, so the value is tried both bare and
// re-quoted: bare for rules that stop at whitespace, quoted so a value with
// spaces (e.g. a passphrase) is captured whole.
func keyContexts(key string) []detectContext {
	return []detectContext{{key + "=", ""}, {key + `="`, `"`}}
}

// redactKeyedString redacts a scalar value that appears under the mapping key
// key. The key is prepended as detection context on the first line so that
// keyword-anchored rules (e.g. aws_secret_access_key, whose regex requires the
// key name adjacent to the value) still fire, but only the value is redacted.
// Offsets from matches within the value are translated back to be value-relative.
func redactKeyedString(key, val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	if key == "" {
		return redactString(val, d, replacer, findings)
	}
	return redactInContext(keyContexts(key), val, d, replacer, findings)
}

// redactPairValue redacts the value half of a {name: ..., value: ...} pair
// (Portainer, Kubernetes env, ECS, CloudFormation tags). The sibling name is
// the real key, so it is used as detection context instead of "value": as
// NAME=value for keyword-anchored rules, and as the JSON pair itself so the
// name-value-secret rule can match regardless of the value's entropy.
func redactPairValue(name, val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	contexts := keyContexts(name)
	if !strings.ContainsAny(name, `"\`) {
		contexts = append(contexts, detectContext{`{"name":"` + name + `","value":"`, `"`})
	}
	return redactInContext(contexts, val, d, replacer, findings)
}

// redactInContext detects against each context wrapped around the first line
// of val, keeping only matches that fall entirely within the value, remapped
// to value-relative offsets. Where findings from different contexts overlap,
// they merge into one finding so a value is counted once and never partially
// redacted.
// Later lines are detected without context.
func redactInContext(contexts []detectContext, val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	val, changed := redactMultilineInto(val, d, replacer, findings)
	lines := strings.Split(val, "\n")
	for i, line := range lines {
		var found []detect.Finding
		if i == 0 {
			var candidates []detect.Finding
			hasEmpty := false
			for _, c := range contexts {
				for _, f := range d.Detect(c.prefix + line + c.suffix) {
					if f.Start < len(c.prefix) || f.End > len(c.prefix)+len(line) {
						continue // match touches the synthetic context; ignore it
					}
					f.Start -= len(c.prefix)
					f.End -= len(c.prefix)
					candidates = append(candidates, f)
					hasEmpty = hasEmpty || f.Start >= f.End
				}
			}
			found = mergeAllWidest(candidates, line, hasEmpty)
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

// mergeWidest adds f to kept. Where f overlaps a kept finding, one finding
// covers both: the wider one when it contains the other, otherwise the union
// of the two spans, so no part of either match stays unredacted.
func mergeWidest(kept []detect.Finding, f detect.Finding, line string) []detect.Finding {
	out := make([]detect.Finding, 0, len(kept)+1)
	grown := false
	for _, k := range kept {
		if f.Start >= k.End || k.Start >= f.End {
			out = append(out, k)
			continue
		}
		if k.Start <= f.Start && f.End <= k.End {
			return kept
		}
		if f.Start <= k.Start && k.End <= f.End {
			continue
		}
		u := f
		if k.End-k.Start > f.End-f.Start {
			u = k
		}
		u.Start, u.End = min(f.Start, k.Start), max(f.End, k.End)
		u.Value = line[u.Start:u.End]
		f, grown = u, true
	}
	if grown {
		// The union can now reach a finding that was checked before it grew.
		return mergeWidest(out, f, line)
	}
	return append(out, f)
}

// mergeAllWidest folds candidates into one list with mergeWidest, in order.
// A custom pattern can match an empty string, and mergeSet cannot index an
// empty span, so such input takes the direct path.
func mergeAllWidest(candidates []detect.Finding, line string, hasEmpty bool) []detect.Finding {
	if hasEmpty || len(candidates) < 2 {
		var kept []detect.Finding
		for _, f := range candidates {
			kept = mergeWidest(kept, f, line)
		}
		return kept
	}
	m := newMergeSet(line)
	for _, f := range candidates {
		m.add(f)
	}
	return m.result()
}

// mergeSet gives the same result as a fold of mergeWidest over findings with
// non-empty spans, in time near linear in the line length plus the number of
// findings.
//
// mergeWidest keeps its list pairwise disjoint, and a union only grows over
// the spans of the kept findings it absorbs. So adding f touches only the kept
// findings that overlap f, processed in list order, and puts the result at
// the end of the list. mergeSet finds those findings through a byte index.
type mergeSet struct {
	line  string
	owner []int32 // per byte of line: 1 + id of a finding that covers it, or 0
	// parent links an absorbed finding to the finding that absorbed it, so
	// the owner entries of absorbed findings resolve to the live finding.
	parent []int
	items  []detect.Finding // by id, in insertion order
	live   []bool
	ids    []int
}

func newMergeSet(line string) *mergeSet {
	return &mergeSet{line: line, owner: make([]int32, len(line))}
}

func (m *mergeSet) root(id int) int {
	r := id
	for m.parent[r] != r {
		r = m.parent[r]
	}
	for m.parent[id] != r {
		m.parent[id], id = r, m.parent[id]
	}
	return r
}

func (m *mergeSet) add(f detect.Finding) {
	// Live findings are disjoint, so a walk over f's span meets each
	// overlapping finding once, in increasing offset order.
	ids := m.ids[:0]
	for b := f.Start; b < f.End; {
		o := m.owner[b]
		if o == 0 {
			b++
			continue
		}
		r := m.root(int(o) - 1)
		ids = append(ids, r)
		b = m.items[r].End
	}
	m.ids = ids
	slices.Sort(ids)

	u := f
	for _, id := range ids {
		k := m.items[id]
		if k.Start <= u.Start && u.End <= k.End {
			return
		}
		if u.Start <= k.Start && k.End <= u.End {
			continue
		}
		w := u
		if k.End-k.Start > u.End-u.Start {
			w = k
		}
		w.Start, w.End = min(u.Start, k.Start), max(u.End, k.End)
		w.Value = m.line[w.Start:w.End]
		u = w
	}

	id := len(m.items)
	m.items = append(m.items, u)
	m.live = append(m.live, true)
	m.parent = append(m.parent, id)
	for b := f.Start; b < f.End; {
		if o := m.owner[b]; o != 0 {
			b = m.items[m.root(int(o)-1)].End
			continue
		}
		m.owner[b] = int32(id + 1)
		b++
	}
	for _, k := range ids {
		m.parent[k] = id
		m.live[k] = false
	}
}

func (m *mergeSet) result() []detect.Finding {
	var out []detect.Finding
	for id, f := range m.items {
		if m.live[id] {
			out = append(out, f)
		}
	}
	return out
}

// pairName returns the sibling name of a {name, value} style object, given a
// lookup of the object's string fields. It reports false when the object has
// no value field or no name/key field.
func pairName(field func(string) (string, bool)) (string, bool) {
	if _, ok := field("value"); !ok {
		if _, ok := field("Value"); !ok {
			return "", false
		}
	}
	for _, k := range []string{"name", "Name", "key", "Key"} {
		if n, ok := field(k); ok && n != "" {
			return n, true
		}
	}
	return "", false
}

// isPairValueKey reports whether k is the value field of a {name, value} pair.
func isPairValueKey(k string) bool {
	return k == "value" || k == "Value"
}

// ProcessJSON parses JSON, redacts string values, and preserves structure.
// Input with several JSON values one after another gives the redacted values
// one after another, separated by newlines. Object keys are not changed, so
// a caller can find a value again by its path. Process also redacts keys.
func ProcessJSON(input string, detector *detect.Detector, replacer redact.Replacer) (string, []detect.Finding) {
	out, findings, ok := processJSON(input, detector, replacer, false)
	if !ok {
		// Fall back to plaintext if JSON parsing fails.
		return ProcessPlain(input, detector, replacer)
	}
	return out, findings
}

// processJSON is ProcessJSON without the plain-text fallback. It redacts
// object keys when keys is set. ok is false when input is not JSON.
func processJSON(input string, detector *detect.Detector, replacer redact.Replacer, keys bool) (string, []detect.Finding, bool) {
	var vals []any
	var data any
	dec := json.NewDecoder(strings.NewReader(input))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return "", nil, false
	}
	vals = append(vals, data)
	if dec.More() {
		stream, err := decodeJSONStream(input)
		if err != nil {
			return "", nil, false
		}
		vals = stream
	}

	var allFindings []detect.Finding
	indent := indentOf(input)
	outs := make([]string, len(vals))
	for i, v := range vals {
		w := jsonWalker{d: detector, replacer: replacer, findings: &allFindings, keys: keys}
		redacted := w.walk(v, "")
		var (
			out []byte
			err error
		)
		if indent == "" {
			out, err = json.Marshal(redacted)
		} else {
			out, err = json.MarshalIndent(redacted, "", indent)
		}
		if err != nil {
			return "", nil, false
		}
		outs[i] = string(out)
	}
	return strings.Join(outs, "\n"), allFindings, true
}

// jsonWalker redacts decoded JSON values. It redacts object keys when keys is
// set.
type jsonWalker struct {
	d        *detect.Detector
	replacer redact.Replacer
	findings *[]detect.Finding
	keys     bool
}

// walk redacts v. inherited is the kind of an object that does not name its
// own, such as an item of a SecretList.
func (w jsonWalker) walk(v any, inherited string) any {
	d, replacer, findings := w.d, w.replacer, w.findings
	switch val := v.(type) {
	case map[string]any:
		result := make(map[string]any, len(val))
		name, isPair := pairName(func(k string) (string, bool) {
			s, ok := val[k].(string)
			return s, ok
		})
		kind, ok := val["kind"].(string)
		if !ok {
			kind = inherited
		}
		for k, child := range val {
			if payload, ok := child.(map[string]any); ok && isSecretPayload(kind, k) {
				result[k] = w.secretPayload(payload)
				continue
			}
			// Redact string values with their key as detection context so
			// keyword-anchored rules match; recurse into everything else.
			if s, ok := child.(string); ok {
				if k == lastAppliedAnnotation {
					s, _ = redactLastApplied(s, d, replacer, findings)
				}
				redactFn := redactKeyedString
				ctxKey := k
				if isPair && isPairValueKey(k) {
					redactFn, ctxKey = redactPairValue, name
				}
				if red, changed := redactFn(ctxKey, s, d, replacer, findings); changed {
					s = red
				}
				result[k] = s
				continue
			}
			if arr, ok := child.([]any); ok {
				result[k] = w.array(k, arr, itemKind(kind, k))
				continue
			}
			result[k] = w.walk(child, "")
		}
		return w.redactKeys(result)
	case []any:
		result := make([]any, len(val))
		for i, child := range val {
			result[i] = w.walk(child, "")
		}
		return result
	case string:
		if result, changed := redactString(val, d, replacer, findings); changed {
			return result
		}
		return val
	default:
		return val
	}
}

// array redacts an array that is the value of key. Its strings get key as
// detection context, the same as a string value of key. Objects in it get
// kind as their inherited kind.
func (w jsonWalker) array(key string, arr []any, kind string) []any {
	result := make([]any, len(arr))
	for i, child := range arr {
		switch c := child.(type) {
		case string:
			if red, changed := redactKeyedString(key, c, w.d, w.replacer, w.findings); changed {
				c = red
			}
			result[i] = c
		case []any:
			result[i] = w.array(key, c, "")
		default:
			result[i] = w.walk(child, kind)
		}
	}
	return result
}

// redactKeys runs every key of m through the detector when w.keys is set.
// Two keys that become the same text stay two keys: the later one in sorted
// order gets a " (n)" suffix.
func (w jsonWalker) redactKeys(m map[string]any) map[string]any {
	if !w.keys {
		return m
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var changed []string
	renamed := make(map[string]string)
	for _, k := range keys {
		if red, ok := redactString(k, w.d, w.replacer, w.findings); ok && red != k {
			changed = append(changed, k)
			renamed[k] = red
		}
	}
	if len(changed) == 0 {
		return m
	}
	next := make(map[string]int)
	for _, k := range changed {
		child := m[k]
		delete(m, k)
		base := renamed[k]
		name := base
		if _, taken := m[name]; taken {
			n := max(next[base], 2)
			for {
				name = base + " (" + strconv.Itoa(n) + ")"
				n++
				if _, taken := m[name]; !taken {
					break
				}
			}
			next[base] = n
		}
		m[name] = child
	}
	return m
}

func (w jsonWalker) secretPayload(payload map[string]any) map[string]any {
	result := make(map[string]any, len(payload))
	for k, child := range payload {
		if s, ok := child.(string); ok {
			result[k], _ = redactSecretPayloadValue(s, w.d, w.replacer, w.findings)
			continue
		}
		result[k] = w.walk(child, "")
	}
	return w.redactKeys(result)
}

// indentOf tries to detect the indentation used in the original JSON.
// Returns "" for single-line/minified input.
func indentOf(input string) string {
	lines := strings.Split(input, "\n")
	if len(lines) <= 1 {
		return ""
	}
	second := lines[1]
	trimmed := strings.TrimLeft(second, " \t")
	if len(second) > len(trimmed) {
		return second[:len(second)-len(trimmed)]
	}
	return ""
}
