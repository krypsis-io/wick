package agentproxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/krypsis-io/wick"
	"github.com/krypsis-io/wick/detect"
)

var tokenPattern = regexp.MustCompile(`\[[A-Z0-9-]+-[0-9]+\]`)

func testFinding(value string) detect.Finding {
	return detect.Finding{Category: "secret", RuleID: "rule", Value: value, End: len(value), Line: 1}
}

func testTokens(t *testing.T, maxEntries int, maxBytes int64) *Tokens {
	t.Helper()
	tokens, err := newTokens(TokenOptions{}, maxEntries, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

func tokenSession(t *testing.T, tokens *Tokens, handler http.Handler) *Session {
	t.Helper()
	l := defaultLimits()
	l.regular, l.streams = 1024, 1024
	r, err := newResponder(ResponseOptions{Detector: proxyDetector(t, false), Replacer: tokens}, l)
	if err != nil {
		t.Fatal(err)
	}
	return responderSession(t, r, handler)
}

func TestTokenLimitsMatchDesign(t *testing.T) {
	if maxTokenEntries != 100_000 {
		t.Errorf("maxTokenEntries = %d, want 100000", maxTokenEntries)
	}
	if maxTokenBytes != 32<<20 {
		t.Errorf("maxTokenBytes = %d, want 32 MiB", maxTokenBytes)
	}
}

// Without a token file, the session must not ask for a key, which the CLI
// keeps in the system keychain, and must not write a file.
func TestTokensWithoutSaveFileUseNoKeyOrFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "data"))

	var keyCalls atomic.Int32
	tokens, err := NewTokens(TokenOptions{Key: func() ([]byte, error) {
		keyCalls.Add(1)
		return nil, errors.New("the key was requested")
	}})
	if err != nil {
		t.Fatal(err)
	}
	key := randomAWSKeyID(t)
	s := tokenSession(t, tokens, serveJSON(`{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"a"},"data":{"k":"`+key+`"}}`))
	got := do(t, s, "GET", "/api/v1/namespaces/default/configmaps/a")
	wantOK(t, got)
	wantAbsent(t, got, key)
	if !tokenPattern.MatchString(got.body) {
		t.Errorf("the response has no token: %s", got.body)
	}
	if err := tokens.Save(); err != nil {
		t.Fatal(err)
	}

	if n := keyCalls.Load(); n != 0 {
		t.Errorf("the key function ran %d times without a token file", n)
	}
	err = filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != dir {
			t.Errorf("the session created %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// fetch sends one GET request to the session. It does not call t.Fatal, so
// that goroutines can use it.
func fetch(client *http.Client, s *Session, target string) (string, error) {
	req, err := http.NewRequest("GET", "https://"+s.Addr()+target, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status code %d for %s: %s", resp.StatusCode, target, body)
	}
	return string(body), nil
}

// One value must get one token, also when JSON bodies, watch streams and pod
// logs that hold it run at the same time.
func TestTokensOneValueInConcurrentResponses(t *testing.T) {
	const values, rounds = 8, 6
	keys := make([]string, values)
	for i := range keys {
		keys[i] = randomAWSKeyID(t)
	}
	object := func(i int) string {
		return `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"a","namespace":"ns-` + fmt.Sprint(i) + `"},"data":{"k":"` + keys[i] + `"}}`
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		var i int
		if _, err := fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/ns-"), "%d/", &i); err != nil || i < 0 || i >= values {
			http.Error(w, "unknown path", http.StatusNotFound)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/log"):
			serve("text/plain", "line "+keys[i]+"\n")(w, r)
		case r.URL.Query().Has("watch"):
			serveJSON(`{"type":"ADDED","object":`+object(i)+"}\n")(w, r)
		case strings.HasSuffix(r.URL.Path, "/configmaps"):
			serveJSON(`{"kind":"ConfigMapList","apiVersion":"v1","metadata":{},"items":[`+object(i)+`]}`)(w, r)
		default:
			serveJSON(object(i))(w, r)
		}
	}
	tokens := testTokens(t, maxTokenEntries, maxTokenBytes)
	s := tokenSession(t, tokens, http.HandlerFunc(handler))
	client := sessionClient(t, s)

	type result struct {
		value int
		body  string
		err   error
	}
	var targets []struct {
		value  int
		target string
	}
	for range rounds {
		for i := range values {
			ns := fmt.Sprintf("/api/v1/namespaces/ns-%d", i)
			for _, target := range []string{ns + "/configmaps/a", ns + "/configmaps", ns + "/configmaps?watch=true", ns + "/pods/p/log"} {
				targets = append(targets, struct {
					value  int
					target string
				}{i, target})
			}
		}
	}
	results := make(chan result, len(targets))
	var wg sync.WaitGroup
	start := make(chan struct{})
	// More connections at once than this can pass the listen backlog of
	// the test upstream, which then resets connections.
	sem := make(chan struct{}, 48)
	for _, tg := range targets {
		wg.Go(func() {
			<-start
			sem <- struct{}{}
			defer func() { <-sem }()
			body, err := fetch(client, s, tg.target)
			results <- result{value: tg.value, body: body, err: err}
		})
	}
	close(start)
	wg.Wait()
	close(results)

	tokenOf := make(map[int]string)
	valueOf := make(map[string]int)
	for res := range results {
		if res.err != nil {
			t.Error(res.err)
			continue
		}
		for _, key := range keys {
			if strings.Contains(res.body, key) {
				t.Errorf("a response holds a generated value: %s", res.body)
			}
		}
		found := tokenPattern.FindAllString(res.body, -1)
		if len(found) == 0 {
			t.Errorf("a response for value %d has no token: %s", res.value, res.body)
			continue
		}
		for _, token := range found {
			if prev, ok := tokenOf[res.value]; ok && prev != token {
				t.Errorf("value %d has the tokens %s and %s", res.value, prev, token)
			}
			tokenOf[res.value] = token
			if prev, ok := valueOf[token]; ok && prev != res.value {
				t.Errorf("token %s is used for values %d and %d", token, prev, res.value)
			}
			valueOf[token] = res.value
		}
	}
	tokens.mu.Lock()
	entries := len(tokens.byKey)
	tokens.mu.Unlock()
	if entries != values {
		t.Errorf("the token map has %d entries, want %d", entries, values)
	}
}

func TestTokensByteLimit(t *testing.T) {
	a, b, c := strings.Repeat("a", 10), strings.Repeat("b", 20), "cccc"
	// [RULE-1] and [RULE-2] are 8 bytes each: a needs 18 bytes and c 12.
	tokens := testTokens(t, maxTokenEntries, 30)

	if got := tokens.Replace(a, testFinding(a)); got != "[RULE-1]" {
		t.Fatalf("a = %q, want [RULE-1]", got)
	}
	if got := tokens.Replace(b, testFinding(b)); got != "[REDACTED]" {
		t.Errorf("a value past the byte limit = %q, want [REDACTED]", got)
	}
	if got := tokens.Replace(c, testFinding(c)); got != "[RULE-2]" {
		t.Errorf("a value that fits the byte limit = %q, want [RULE-2]", got)
	}
	if got := tokens.Replace(a, testFinding(a)); got != "[RULE-1]" {
		t.Errorf("a value with a token = %q after the limit, want [RULE-1]", got)
	}
	if got := tokens.Replace(b, testFinding(b)); got != "[REDACTED]" {
		t.Errorf("a value past the byte limit = %q on the second call, want [REDACTED]", got)
	}
	if tokens.bytes != 30 {
		t.Errorf("the token map holds %d bytes, want 30", tokens.bytes)
	}
}

func TestTokensEntryLimit(t *testing.T) {
	tokens := testTokens(t, 3, maxTokenBytes)
	values := make([]string, 5)
	for i := range values {
		values[i] = randomToken(t)
	}
	for i, v := range values {
		want := fmt.Sprintf("[RULE-%d]", i+1)
		if i >= 3 {
			want = "[REDACTED]"
		}
		if got := tokens.Replace(v, testFinding(v)); got != want {
			t.Errorf("value %d = %q, want %q", i, got, want)
		}
	}
	if got := tokens.Replace(values[1], testFinding(values[1])); got != "[RULE-2]" {
		t.Errorf("a value with a token = %q after the limit, want [RULE-2]", got)
	}

	// Through a session, a value past the limit is redacted, not passed on.
	keys := []string{randomAWSKeyID(t), randomAWSKeyID(t)}
	tokens = testTokens(t, 1, maxTokenBytes)
	s := tokenSession(t, tokens, serve("text/plain", keys[0]+"\n"+keys[1]+"\n"))
	got := do(t, s, "GET", "/api/v1/namespaces/default/pods/p/log")
	wantOK(t, got)
	for _, key := range keys {
		wantAbsent(t, got, key)
	}
	lines := strings.Split(strings.TrimSuffix(got.body, "\n"), "\n")
	if len(lines) != 2 || !tokenPattern.MatchString(lines[0]) || !strings.Contains(lines[1], "[REDACTED]") {
		t.Errorf("the log = %q, want a token on line 1 and [REDACTED] on line 2", got.body)
	}
}

func TestTokensSaveFile(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tokens.enc")
	opts := TokenOptions{SaveFile: path, Key: func() ([]byte, error) { return key, nil }}
	a, b := randomToken(t), randomToken(t)

	tokens, err := NewTokens(opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokens.Replace(a, testFinding(a)); got != "[RULE-1]" {
		t.Fatalf("a = %q, want [RULE-1]", got)
	}
	if err := tokens.Save(); err != nil {
		t.Fatal(err)
	}
	tm, err := wick.LoadTokenMap(key, path)
	if err != nil {
		t.Fatal(err)
	}
	if entries := tm.Entries(); len(entries) != 1 || entries[0].Original != a || entries[0].Replacement != "[RULE-1]" {
		t.Errorf("the saved entries = %+v, want one entry for a", entries)
	}

	// A new session continues the saved token map.
	tokens, err = NewTokens(opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokens.Replace(a, testFinding(a)); got != "[RULE-1]" {
		t.Errorf("a = %q in the next session, want [RULE-1]", got)
	}
	if got := tokens.Replace(b, testFinding(b)); got != "[RULE-2]" {
		t.Errorf("b = %q in the next session, want [RULE-2]", got)
	}
}

func TestTokensSaveFileNeedsAKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.enc")
	cases := map[string]func() ([]byte, error){
		"no key function": nil,
		"key error":       func() ([]byte, error) { return nil, errors.New("no key") },
		"short key":       func() ([]byte, error) { return make([]byte, 16), nil },
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewTokens(TokenOptions{SaveFile: path, Key: key}); err == nil {
				t.Error("NewTokens accepted a token file without a usable key")
			}
		})
	}
}

func TestTokensKeepNoSourceText(t *testing.T) {
	tokens := testTokens(t, maxTokenEntries, maxTokenBytes)
	value := randomToken(t)
	line := "before " + value + " after"
	tokens.Replace(line[7:7+len(value)], testFinding(value))
	tokens.mu.Lock()
	e := tokens.byKey[tokenKey{rule: "rule", value: value}]
	tokens.mu.Unlock()
	start := unsafe.StringData(line)
	stored := unsafe.StringData(e.Original)
	if uintptr(unsafe.Pointer(stored)) >= uintptr(unsafe.Pointer(start)) && uintptr(unsafe.Pointer(stored)) < uintptr(unsafe.Pointer(start))+uintptr(len(line)) {
		t.Error("the token map keeps the memory of the source line")
	}
}

// A Secret data value is base64. The token belongs to the decoded value, so
// that the value has one token in data and in the last-applied annotation. The
// same value in a pod log gets the token of the detector rule, not the token of
// the Secret.
func TestTokensSecretDataSeparateFromPodLog(t *testing.T) {
	key := randomAWSKeyID(t)
	applied := `{"kind":"Secret","apiVersion":"v1","data":{"k":"` + b64(key) + `"}}`
	secretBody := toJSON(t, map[string]any{
		"kind":       "Secret",
		"apiVersion": "v1",
		"metadata": map[string]any{
			"name":        "s",
			"annotations": map[string]any{"kubectl.kubernetes.io/last-applied-configuration": applied},
		},
		"data": map[string]any{"k": b64(key)},
	})
	handler := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/log") {
			serve("text/plain", "line "+key+"\n")(w, r)
			return
		}
		serveJSON(secretBody)(w, r)
	}
	tokens := testTokens(t, maxTokenEntries, maxTokenBytes)
	s := tokenSession(t, tokens, http.HandlerFunc(handler))

	secretToken := func() string {
		t.Helper()
		secret := do(t, s, "GET", "/api/v1/namespaces/default/secrets/s")
		wantOK(t, secret)
		wantAbsent(t, secret, key)
		wantAbsent(t, secret, b64(key))
		data, ok := at(t, decodeBody(t, secret.body), "data", "k").(string)
		if !ok {
			t.Fatalf("the Secret has no data value: %s", secret.body)
		}
		placeholder, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			t.Fatalf("the data value is not base64: %s", data)
		}
		if !tokenPattern.Match(placeholder) {
			t.Fatalf("the data value is not a token: %s", placeholder)
		}
		gotApplied, _ := at(t, decodeBody(t, secret.body), "metadata", "annotations", "kubectl.kubernetes.io/last-applied-configuration").(string)
		if !strings.Contains(gotApplied, string(placeholder)) {
			t.Errorf("the last-applied annotation does not hold the token %s: %s", placeholder, gotApplied)
		}
		return string(placeholder)
	}
	logToken := func() string {
		t.Helper()
		log := do(t, s, "GET", "/api/v1/namespaces/default/pods/p/log")
		wantOK(t, log)
		wantAbsent(t, log, key)
		tok, ok := strings.CutPrefix(strings.TrimSuffix(log.body, "\n"), "line ")
		if !ok || !tokenPattern.MatchString(tok) {
			t.Fatalf("the log = %q, want one token", log.body)
		}
		return tok
	}

	fromSecret, fromLog := secretToken(), logToken()
	if fromSecret == fromLog {
		t.Errorf("the Secret value and the log value have the same token %s", fromSecret)
	}
	if got := secretToken(); got != fromSecret {
		t.Errorf("the Secret token changed from %s to %s", fromSecret, got)
	}
	if got := logToken(); got != fromLog {
		t.Errorf("the log token changed from %s to %s", fromLog, got)
	}

	tokens.mu.Lock()
	defer tokens.mu.Unlock()
	for k := range tokens.byKey {
		if k.value == b64(key) {
			t.Errorf("the token map has an entry for the base64 form of the data value under rule %s", k.rule)
		}
	}
}

func TestTokensKeyedByRule(t *testing.T) {
	tokens := testTokens(t, maxTokenEntries, maxTokenBytes)
	value := randomToken(t)
	other := detect.Finding{Category: "secret", RuleID: "other", Value: value, End: len(value), Line: 1}

	a := tokens.Replace(value, testFinding(value))
	b := tokens.Replace(value, other)
	if a != "[RULE-1]" || b != "[OTHER-1]" {
		t.Fatalf("tokens = %s and %s, want [RULE-1] and [OTHER-1]", a, b)
	}
	if got := tokens.Replace(value, testFinding(value)); got != a {
		t.Errorf("the second token of rule = %s, want %s", got, a)
	}
	if got := tokens.Replace(value, other); got != b {
		t.Errorf("the second token of other = %s, want %s", got, b)
	}
}

// A token file can hold one value under two rules, and a new session keeps
// both tokens.
func TestTokensSaveFileOneValueTwoRules(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	opts := TokenOptions{SaveFile: filepath.Join(t.TempDir(), "tokens.enc"), Key: func() ([]byte, error) { return key, nil }}
	value := randomToken(t)
	other := detect.Finding{Category: "secret", RuleID: "other", Value: value, End: len(value), Line: 1}

	tokens, err := NewTokens(opts)
	if err != nil {
		t.Fatal(err)
	}
	a, b := tokens.Replace(value, testFinding(value)), tokens.Replace(value, other)
	if err := tokens.Save(); err != nil {
		t.Fatal(err)
	}
	tokens, err = NewTokens(opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokens.Replace(value, testFinding(value)); got != a {
		t.Errorf("the token of rule = %s in the next session, want %s", got, a)
	}
	if got := tokens.Replace(value, other); got != b {
		t.Errorf("the token of other = %s in the next session, want %s", got, b)
	}
}

// writeTokenFile writes a token file with the JSON body that SaveTokenMap
// encrypts, so that a test can write entries that SaveTokenMap cannot.
func writeTokenFile(t *testing.T, key []byte, body string) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tokens.enc")
	if err := os.WriteFile(path, gcm.Seal(nonce, nonce, []byte(body), nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTokensRejectBadTokenFile(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	entry := func(token, original string) string {
		return `"` + token + `":{"original":"` + original + `","replacement":"` + token + `","category":"secret","rule_id":"rule","count":1}`
	}
	cases := []struct {
		name       string
		body       string
		maxEntries int
		maxBytes   int64
	}{
		{"other tag", "{" + entry("[OTHER-1]", "a") + "}", 10, 1000},
		{"leading zero", "{" + entry("[RULE-01]", "a") + "}", 10, 1000},
		{"no number", "{" + entry("[RULE-]", "a") + "}", 10, 1000},
		{"plain text", "{" + entry("REDACTED", "a") + "}", 10, 1000},
		{"one rule and value twice", "{" + entry("[RULE-1]", "a") + "," + entry("[RULE-2]", "a") + "}", 10, 1000},
		{"one token twice", `{"[RULE-1]":{"original":"a","replacement":"[RULE-1]","rule_id":"rule"},"[RULE-2]":{"original":"b","replacement":"[RULE-1]","rule_id":"rule"}}`, 10, 1000},
		{"null entry", `{"[RULE-1]":null}`, 10, 1000},
		{"entry limit", "{" + entry("[RULE-1]", "a") + "," + entry("[RULE-2]", "b") + "}", 1, 1000},
		{"byte limit", "{" + entry("[RULE-1]", "aaaa") + "," + entry("[RULE-2]", "bbbb") + "}", 10, 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTokenFile(t, key, tc.body)
			opts := TokenOptions{SaveFile: path, Key: func() ([]byte, error) { return key, nil }}
			if _, err := newTokens(opts, tc.maxEntries, tc.maxBytes); err == nil {
				t.Error("newTokens accepted the token file")
			}
		})
	}
	// The same checks accept a good file.
	path := writeTokenFile(t, key, "{"+entry("[RULE-1]", "aaaa")+","+entry("[RULE-2]", "bbbb")+"}")
	tokens, err := newTokens(TokenOptions{SaveFile: path, Key: func() ([]byte, error) { return key, nil }}, 2, 24)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokens.Replace("aaaa", testFinding("aaaa")); got != "[RULE-1]" {
		t.Errorf("a loaded value = %q, want [RULE-1]", got)
	}
}
