package agentproxy

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/krypsis-io/wick"
	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

// The limits of the token map of one session. The design document has the
// same values.
const (
	maxTokenEntries = 100_000
	maxTokenBytes   = 32 << 20
)

// TokenOptions holds the parts of a token map.
type TokenOptions struct {
	// SaveFile is the path of an encrypted token map file. When it is empty,
	// the token map stays in memory, and NewTokens and Save do not read or
	// write a file and do not call Key.
	SaveFile string
	// Key returns the 256-bit key of SaveFile. NewTokens calls it once when
	// SaveFile is set.
	Key func() ([]byte, error)
}

// Tokens is the token map of one session. It is a redact.Replacer that gives
// each unique pair of rule and value a stable token of the form [RULEID-N].
// One Tokens value serves every response of a session, so a pair gets the
// same token in JSON bodies, watch streams and pod logs, also when they run at
// the same time. One value that two rules find gets two tokens. A Secret
// value masked by its position therefore has a token that is separate from
// the token of the same value found by a detector rule in other text.
//
// When the map holds its limit of entries or bytes, a new value becomes
// [REDACTED]. Values that already have a token keep it.
type Tokens struct {
	mu      sync.Mutex
	byKey   map[tokenKey]*redact.TokenEntry
	counter map[string]int
	used    map[string]bool
	bytes   int64

	maxEntries int
	maxBytes   int64

	saveFile string
	key      []byte
}

// NewTokens returns an empty token map. When opts.SaveFile names a file that
// exists, the token map continues from the entries of that file.
func NewTokens(opts TokenOptions) (*Tokens, error) {
	return newTokens(opts, maxTokenEntries, maxTokenBytes)
}

func newTokens(opts TokenOptions, maxEntries int, maxBytes int64) (*Tokens, error) {
	t := &Tokens{
		byKey:      make(map[tokenKey]*redact.TokenEntry),
		counter:    make(map[string]int),
		used:       make(map[string]bool),
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
	}
	if opts.SaveFile == "" {
		return t, nil
	}
	if opts.Key == nil {
		return nil, errors.New("agentproxy: a token file needs a key")
	}
	key, err := opts.Key()
	if err != nil {
		return nil, fmt.Errorf("agentproxy: cannot get the key of the token file: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("agentproxy: the key of the token file must be 32 bytes, got %d", len(key))
	}
	t.saveFile, t.key = opts.SaveFile, key

	switch _, err := os.Stat(opts.SaveFile); {
	case errors.Is(err, os.ErrNotExist):
		return t, nil
	case err != nil:
		return nil, fmt.Errorf("agentproxy: %w", err)
	}
	tm, err := wick.LoadTokenMap(key, opts.SaveFile)
	if err != nil {
		return nil, fmt.Errorf("agentproxy: %w", err)
	}
	entries := tm.Entries()
	if len(entries) > maxEntries {
		return nil, fmt.Errorf("agentproxy: the token file has %d entries, more than the limit of %d", len(entries), maxEntries)
	}
	for _, e := range entries {
		tag := strings.ToUpper(e.RuleID)
		n := tokenNumber(e.Replacement, tag)
		if n <= 0 || e.Replacement != token(tag, n) {
			return nil, errors.New("agentproxy: the token file has a replacement that is not a token of its rule")
		}
		k := tokenKey{rule: e.RuleID, value: e.Original}
		if _, ok := t.byKey[k]; ok {
			return nil, errors.New("agentproxy: the token file has two entries for one rule and value")
		}
		if t.used[e.Replacement] {
			return nil, errors.New("agentproxy: the token file has two entries for one token")
		}
		t.bytes += entryBytes(e.Original, e.Replacement)
		if t.bytes > maxBytes {
			return nil, fmt.Errorf("agentproxy: the token file holds more than the limit of %d bytes", maxBytes)
		}
		t.byKey[k] = &redact.TokenEntry{
			Original:    e.Original,
			Replacement: e.Replacement,
			Category:    e.Category,
			RuleID:      e.RuleID,
			Count:       e.Count,
		}
		t.used[e.Replacement] = true
		t.counter[tag] = max(t.counter[tag], n)
	}
	return t, nil
}

type tokenKey struct{ rule, value string }

func token(tag string, n int) string { return "[" + tag + "-" + strconv.Itoa(n) + "]" }

func entryBytes(value, token string) int64 { return int64(len(value) + len(token)) }

// tokenNumber returns N for a token of the form [TAG-N], or 0.
func tokenNumber(token, tag string) int {
	digits, ok := strings.CutPrefix(token, "["+tag+"-")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSuffix(digits, "]"))
	if err != nil {
		return 0
	}
	return n
}

// Replace returns the token of value for the rule of finding. It satisfies
// redact.Replacer.
func (t *Tokens) Replace(value string, finding detect.Finding) string {
	t.mu.Lock()
	defer t.mu.Unlock()

	if e, ok := t.byKey[tokenKey{rule: finding.RuleID, value: value}]; ok {
		e.Count++
		return e.Replacement
	}

	tag := strings.ToUpper(finding.RuleID)
	n := t.counter[tag]
	var tok string
	for tok == "" || t.used[tok] {
		n++
		tok = token(tag, n)
	}
	size := entryBytes(value, tok)
	if len(t.byKey) >= t.maxEntries || t.bytes+size > t.maxBytes {
		return redact.Redacted.Replace(value, finding)
	}
	t.counter[tag] = n
	t.used[tok] = true
	t.bytes += size
	// The value is often a substring of a whole line or body. A clone keeps
	// only the value in memory.
	value = strings.Clone(value)
	rule := strings.Clone(finding.RuleID)
	t.byKey[tokenKey{rule: rule, value: value}] = &redact.TokenEntry{
		Original:    value,
		Replacement: tok,
		Category:    strings.Clone(finding.Category),
		RuleID:      rule,
		Count:       1,
	}
	return tok
}

// Save writes the token map to the token file, encrypted with its key. Without
// a token file, Save does nothing.
func (t *Tokens) Save() error {
	if t.saveFile == "" {
		return nil
	}
	t.mu.Lock()
	entries := make([]wick.TokenEntry, 0, len(t.byKey))
	for _, e := range t.byKey {
		entries = append(entries, wick.TokenEntry{
			Original:    e.Original,
			Replacement: e.Replacement,
			Category:    e.Category,
			RuleID:      e.RuleID,
			Count:       e.Count,
		})
	}
	t.mu.Unlock()
	return wick.SaveTokenMap(wick.NewTokenMap(entries), t.key, t.saveFile)
}
