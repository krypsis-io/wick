package agentproxy

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"

	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const podLogPath = "/api/v1/namespaces/payments/pods/web/log"

var (
	testKeyOnce sync.Once
	testKeyText string
	testKeyErr  error
)

// testKey returns a PEM private key that is generated once for each run of
// the test binary, and its lines.
func testKey(t *testing.T) (block string, lines []string) {
	t.Helper()
	testKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			testKeyErr = err
			return
		}
		testKeyText = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	})
	if testKeyErr != nil {
		t.Fatal(testKeyErr)
	}
	lines = strings.Split(strings.TrimSuffix(testKeyText, "\n"), "\n")
	if len(lines) < 10 || len(lines[len(lines)-2]) >= 64 {
		t.Fatalf("the generated key has %d lines and a last body line of %d characters", len(lines), len(lines[len(lines)-2]))
	}
	return testKeyText, lines
}

// randomKeyLine returns 64 random base64 characters.
func randomKeyLine(t *testing.T) string {
	t.Helper()
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func logResponse(body io.Reader) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body)}
}

// redactLog runs input through the log reader with the given redactor.
func redactLog(t *testing.T, input io.Reader, redact func(string) string) string {
	t.Helper()
	return redactLogQuery(t, input, nil, redact)
}

// redactLogQuery runs input through the log reader for a request with the
// given query.
func redactLogQuery(t *testing.T, input io.Reader, query url.Values, redact func(string) string) string {
	t.Helper()
	resp := logResponse(input)
	if err := RedactLogStream(resp, query, redact); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func wantNoLine(t *testing.T, out string, lines []string) {
	t.Helper()
	for _, line := range lines {
		if strings.Contains(out, line) {
			t.Fatalf("the output contains a line of the key block (%d characters long)", len(line))
		}
	}
}

func logStage(req *Request, resp *http.Response) error {
	if IsPodLog(req) {
		return RedactLogStream(resp, resp.Request.URL.Query(), testRedact)
	}
	return errors.New("the request is not a pod log request")
}

func logSession(t *testing.T, handler http.HandlerFunc) *Session {
	t.Helper()
	return startSession(t, Config{
		Upstream: startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)}),
		Response: logStage,
	})
}

func openLog(t *testing.T, s *Session) *http.Response {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+s.Addr()+podLogPath+"?follow=true", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, err := sessionClient(t, s).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200", resp.StatusCode)
	}
	return resp
}

func flush(w http.ResponseWriter) { _ = http.NewResponseController(w).Flush() }

// lineReader reads lines in a goroutine, so that a test can check that no
// line arrives.
type lineReader struct {
	lines chan string
	// err is the error that ended the stream. It is set before lines closes.
	err error
}

func newLineReader(r io.Reader) *lineReader {
	lr := &lineReader{lines: make(chan string, 1024)}
	go func() {
		defer close(lr.lines)
		br := bufio.NewReader(r)
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				lr.lines <- line
			}
			if err != nil {
				lr.err = err
				return
			}
		}
	}()
	return lr
}

func (lr *lineReader) want(t *testing.T, want string) {
	t.Helper()
	select {
	case got, ok := <-lr.lines:
		if !ok {
			t.Fatalf("the stream ended, want line %q", want)
		}
		if got != want {
			t.Fatalf("line = %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("line %q did not arrive", want)
	}
}

func (lr *lineReader) wantNone(t *testing.T) {
	t.Helper()
	select {
	case got, ok := <-lr.lines:
		if ok {
			t.Fatalf("line %q arrived before the upstream completed it", got)
		}
		t.Fatal("the stream ended early")
	case <-time.After(300 * time.Millisecond):
	}
}

// rest returns the lines up to the end of the stream. A stream that ends with
// a read error fails the test.
func (lr *lineReader) rest(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	timeout := time.After(10 * time.Second)
	for {
		select {
		case line, ok := <-lr.lines:
			if !ok {
				if lr.err != io.EOF {
					t.Fatalf("the stream ended with %v after %q, want a clean end", lr.err, sb.String())
				}
				return sb.String()
			}
			sb.WriteString(line)
		case <-timeout:
			t.Fatal("the stream did not end")
		}
	}
}

func TestIsPodLog(t *testing.T) {
	cases := []struct {
		method, target string
		want           bool
	}{
		{"GET", podLogPath, true},
		{"GET", podLogPath + "?follow=true&tailLines=10", true},
		{"HEAD", podLogPath, true},
		{"GET", "/api/v1/namespaces/payments/pods/log/log", true},
		{"GET", "/api/v1/namespaces/payments/pods/web", false},
		{"GET", "/api/v1/namespaces/payments/pods/log", false},
		{"GET", "/api/v1/namespaces/payments/pods/web/status", false},
		{"GET", "/api/v1/namespaces/payments/pods/web/exec", false},
		{"GET", "/api/v1/namespaces/payments/pods/web/log/extra", true},
		{"POST", podLogPath, false},
		{"DELETE", podLogPath, false},
		{"GET", "/api/v1/watch/namespaces/payments/pods/web/log", false},
		{"GET", "/api/v1/proxy/namespaces/payments/pods/web/log", false},
		{"GET", "/apis/metrics.k8s.io/v1beta1/namespaces/payments/pods/web/log", false},
		{"GET", "/api/v2/namespaces/payments/pods/web/log", false},
		{"GET", "/api/v1/pods/web/log", false},
		{"GET", "/api/v1/namespaces/payments/services/web/log", false},
		{"GET", "/api/v1/namespaces/pods/log", false},
		{"GET", "/logs/pods/web/log", false},
	}
	for _, c := range cases {
		u, err := url.Parse(c.target)
		if err != nil {
			t.Fatal(err)
		}
		req, err := ParseRequest(c.method, u)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.target, err)
		}
		if got := IsPodLog(req); got != c.want {
			t.Errorf("IsPodLog(%s %s) = %v, want %v", c.method, c.target, got, c.want)
		}
	}
	if IsPodLog(nil) {
		t.Error("IsPodLog(nil) = true")
	}
}

func TestLogStreamFlushesEachLine(t *testing.T) {
	step := make(chan struct{})
	s := logSession(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "first line\n")
		flush(w)
		<-step
		_, _ = io.WriteString(w, "half")
		flush(w)
		<-step
		_, _ = io.WriteString(w, " line\nlast")
		flush(w)
		<-step
	})
	defer close(step)
	lines := newLineReader(openLog(t, s).Body)

	lines.want(t, "first line\n")
	step <- struct{}{}
	lines.wantNone(t)
	step <- struct{}{}
	lines.want(t, "half line\n")
	lines.wantNone(t)
	step <- struct{}{}
	lines.want(t, "last")
}

func TestLogStreamKeyBlock(t *testing.T) {
	block, keyLines := testKey(t)
	for _, newline := range []string{"\n", "\r\n"} {
		input := strings.ReplaceAll("starting\n"+block+"ready\n", "\n", newline)
		out := redactLog(t, strings.NewReader(input), testRedact)
		wantNoLine(t, out, keyLines)
		if !strings.HasPrefix(out, "starting"+newline) || !strings.HasSuffix(out, newline+"ready"+newline) {
			t.Errorf("the lines around the key block changed: %q", out)
		}
		if !strings.Contains(out, "[REDACTED") {
			t.Errorf("the output has no placeholder: %q", out)
		}
		if strings.Contains(out, incompleteKeyMarker) {
			t.Errorf("a complete key block got the marker: %q", out)
		}
	}
}

func TestLogStreamKeyBlockWithLinePrefix(t *testing.T) {
	_, keyLines := testKey(t)
	var input strings.Builder
	for _, line := range keyLines {
		input.WriteString("2026-01-02T03:04:05.000000000Z " + line + "\n")
	}
	input.WriteString("2026-01-02T03:04:06.000000000Z ready\n")
	out := redactLog(t, strings.NewReader(input.String()), testRedact)
	wantNoLine(t, out, keyLines)
	if !strings.HasSuffix(out, " ready\n") {
		t.Errorf("the line after the key block changed: %q", out)
	}
}

// A redactor that does not remove the block must not let it pass.
func TestLogStreamKeyBlockNotRedacted(t *testing.T) {
	block, keyLines := testKey(t)
	identity := func(s string) string { return s }
	out := redactLog(t, strings.NewReader("starting\n"+block+"ready\n"), identity)
	if want := "starting\n" + logPlaceholder + "\nready\n"; out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("output = %q, want %q", out, want)
	}

	// The redactor removes the headers only.
	headers := func(s string) string { return keyEnd.ReplaceAllString(keyBegin.ReplaceAllString(s, "x"), "x") }
	out = redactLog(t, strings.NewReader("starting\n"+block+"ready\n"), headers)
	if want := "starting\n" + logPlaceholder + "\nready\n"; out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("output = %q, want %q", out, want)
	}
}

func TestLogStreamKeyBlockSplit(t *testing.T) {
	block, keyLines := testKey(t)
	input := "starting\n" + block + "ready\n"
	want := redactLog(t, strings.NewReader(input), testRedact)

	out := redactLog(t, iotest.OneByteReader(strings.NewReader(input)), testRedact)
	if out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("the output of one-byte reads differs from the output of one read: %q", out)
	}

	// The upstream sends the block in three parts. The first part ends in
	// the middle of a line.
	first := strings.Index(block, keyLines[3]) + 20
	second := strings.Index(block, keyLines[len(keyLines)-1])
	step := make(chan struct{})
	s := logSession(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "starting\n"+block[:first])
		flush(w)
		<-step
		_, _ = io.WriteString(w, block[first:second])
		flush(w)
		<-step
		_, _ = io.WriteString(w, block[second:]+"ready\n")
	})
	defer close(step)
	lines := newLineReader(openLog(t, s).Body)

	lines.want(t, "starting\n")
	lines.wantNone(t)
	step <- struct{}{}
	lines.wantNone(t)
	step <- struct{}{}
	if out := "starting\n" + lines.rest(t); out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("the output of a split block differs from the output of one read: %q", out)
	}
}

func TestLogStreamKeyBlockLimits(t *testing.T) {
	const begin, end = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
	body := func(n int) []string {
		lines := make([]string, n)
		for i := range lines {
			lines[i] = randomKeyLine(t)
		}
		return lines
	}
	long := strings.Repeat(randomKeyLine(t), 70<<10/64)

	cases := []struct {
		name       string
		body       []string
		wantMarker bool
	}{
		{"200 lines", body(maxHeldLines - 2), false},
		{"201 lines", body(maxHeldLines - 1), true},
		{"250 lines", body(248), true},
		{"one 70 KiB line", append([]string{long}, body(5)...), true},
		{"70 KiB line after 5 lines", append(body(5), long), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			input := "starting\n" + begin + "\n" + strings.Join(c.body, "\n") + "\n" + end + "\nready\n"
			out := redactLog(t, strings.NewReader(input), testRedact)
			wantNoLine(t, out, c.body)
			if !strings.HasPrefix(out, "starting\n") || !strings.HasSuffix(out, "\nready\n") {
				t.Errorf("the lines around the key block changed: %.200q", out)
			}
			if strings.Contains(out, "PRIVATE KEY") {
				t.Errorf("the output has a key header: %.200q", out)
			}
			markers := strings.Count(out, incompleteKeyMarker+"\n")
			if c.wantMarker && markers != 1 || !c.wantMarker && markers != 0 {
				t.Errorf("the output has %d markers: %.200q", markers, out)
			}
			for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
				if line != "starting" && line != "ready" && !strings.HasPrefix(line, "[REDACTED") {
					t.Errorf("unexpected output line %.80q", line)
				}
			}
		})
	}
}

// A block with no END line must not hide the header of the next block from
// the redactor.
func TestLogStreamSecondBeginLine(t *testing.T) {
	block, keyLines := testKey(t)
	cut := []string{randomKeyLine(t), randomKeyLine(t)}
	input := "starting\n-----BEGIN PRIVATE KEY-----\n" + strings.Join(cut, "\n") + "\n" + block + "ready\n"
	out := redactLog(t, strings.NewReader(input), testRedact)
	wantNoLine(t, out, append(cut, keyLines...))
	if strings.Count(out, incompleteKeyMarker+"\n") != 1 {
		t.Errorf("the output does not have one marker: %q", out)
	}
	if !strings.HasPrefix(out, "starting\n"+incompleteKeyMarker+"\n[REDACTED") || !strings.HasSuffix(out, "\nready\n") {
		t.Errorf("output = %q", out)
	}
}

// randomLongKeyLines returns n lines of 70 random base64 characters, the line
// length of an OpenSSH private key. The 64-character rule does not match them.
func randomLongKeyLines(t *testing.T, n int) []string {
	t.Helper()
	lines := make([]string, n)
	for i := range lines {
		b := make([]byte, 54)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		lines[i] = base64.StdEncoding.EncodeToString(b)[:70]
	}
	return lines
}

// An END header before the BEGIN header on the same line must not end the
// hold that the BEGIN header starts.
func TestLogStreamEndHeaderBeforeBeginHeader(t *testing.T) {
	const begin, end = "-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"
	identity := func(s string) string { return s }
	redactors := []struct {
		name   string
		redact func(string) string
	}{{"detector", testRedact}, {"identity", identity}}

	for _, r := range redactors {
		t.Run("two blocks with no newline between them/"+r.name, func(t *testing.T) {
			first, second := randomLongKeyLines(t, 6), randomLongKeyLines(t, 6)
			input := "starting\n" + begin + "\n" + strings.Join(first, "\n") + "\n" + end + begin + "\n" +
				strings.Join(second, "\n") + "\n" + end + "\nready\n"
			out := redactLog(t, strings.NewReader(input), r.redact)
			wantNoLine(t, out, append(first, second...))
			if strings.Contains(out, "BEGIN OPENSSH PRIVATE KEY") {
				t.Errorf("the output has a key header: %q", out)
			}
			if !strings.HasPrefix(out, "starting\n") || !strings.HasSuffix(out, "\nready\n") {
				t.Errorf("the lines around the key blocks changed: %q", out)
			}
		})
		t.Run("END header text before the BEGIN header/"+r.name, func(t *testing.T) {
			body := randomLongKeyLines(t, 6)
			input := "starting\ndone " + end + " next " + begin + "\n" + strings.Join(body, "\n") + "\n" + end + "\nready\n"
			out := redactLog(t, strings.NewReader(input), r.redact)
			wantNoLine(t, out, body)
			if strings.Contains(out, "BEGIN OPENSSH PRIVATE KEY") {
				t.Errorf("the output has a key header: %q", out)
			}
			if !strings.HasPrefix(out, "starting\n") || !strings.HasSuffix(out, "\nready\n") {
				t.Errorf("the lines around the key block changed: %q", out)
			}
		})
	}
}

// An END header of another block type inside a held block must not end the
// hold. The body lines after it have 70 characters, so the 64-character rule
// does not redact them.
func TestLogStreamEndHeaderOfAnotherBlockType(t *testing.T) {
	const begin, end = "-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"
	identity := func(s string) string { return s }
	body := randomLongKeyLines(t, 8)
	lines := append(append(append([]string{}, body[:3]...), "rotated -----END RSA PRIVATE KEY-----"), body[3:]...)
	input := "starting\n" + begin + "\n" + strings.Join(lines, "\n") + "\n" + end + "\nready\n"
	for _, redact := range []func(string) string{testRedact, identity} {
		out := redactLog(t, strings.NewReader(input), redact)
		wantNoLine(t, out, body)
		if strings.Contains(out, incompleteKeyMarker) {
			t.Errorf("a complete key block got the marker: %q", out)
		}
		if !strings.HasPrefix(out, "starting\n") || !strings.HasSuffix(out, "\nready\n") {
			t.Errorf("the lines around the key block changed: %q", out)
		}
	}

	// The END header can have another letter case than the BEGIN header.
	out := redactLog(t, strings.NewReader("starting\n"+begin+"\n"+strings.Join(body, "\n")+"\n"+strings.ToLower(end)+"\nready\n"), identity)
	if want := "starting\n" + logPlaceholder + "\nready\n"; out != want {
		wantNoLine(t, out, body)
		t.Errorf("output = %q, want %q", out, want)
	}
}

// The key line rules apply to the text after a Kubernetes timestamp.
func TestLogStreamTimestampedKeyLines(t *testing.T) {
	const stamp = "2026-01-02T03:04:05.000000000Z "
	identity := func(s string) string { return s }
	stamped := func(lines ...string) string {
		var sb strings.Builder
		for _, line := range lines {
			sb.WriteString(stamp + line + "\n")
		}
		return sb.String()
	}
	redacted := func(n int) string { return strings.Repeat(stamp+logPlaceholder+"\n", n) }

	// The log starts inside the key, after the BEGIN line.
	_, keyLines := testKey(t)
	tail := keyLines[3:]
	out := redactLog(t, strings.NewReader(stamped("starting")+stamped(tail...)+stamped("ready")), identity)
	if want := stamped("starting") + redacted(len(tail)) + stamped("ready"); out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("output = %q, want %q", out, want)
	}

	// The block reaches the line limit. Its other lines have 70 characters.
	body := randomLongKeyLines(t, 260)
	lines := append(append(append([]string{}, body[:220]...), ""), body[220:]...)
	input := stamped("starting", "-----BEGIN OPENSSH PRIVATE KEY-----") + stamped(lines...) +
		stamped("-----END OPENSSH PRIVATE KEY-----", "ready")
	out = redactLog(t, strings.NewReader(input), identity)
	wantNoLine(t, out, body)
	if strings.Count(out, incompleteKeyMarker+"\n") != 1 {
		t.Errorf("the output does not have one marker: %.200q", out)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("the output has a key header: %.200q", out)
	}
	if !strings.HasPrefix(out, stamped("starting")) || !strings.HasSuffix(out, "\n"+stamped("ready")) {
		t.Errorf("the lines around the key block changed: %.200q", out)
	}

	// Other timestamp forms, and text that is not a timestamp.
	full := randomKeyLine(t)
	for _, c := range []struct{ prefix, want string }{
		{"2026-01-02T03:04:05Z ", "2026-01-02T03:04:05Z " + logPlaceholder},
		{"2026-01-02T03:04:05.123456789+02:00 ", "2026-01-02T03:04:05.123456789+02:00 " + logPlaceholder},
		{"2026-01-02T03:04:05.000000000Z  ", "2026-01-02T03:04:05.000000000Z  " + logPlaceholder},
		{"2026-01-02 03:04:05 ", "2026-01-02 03:04:05 " + full},
		{"INFO 2026-01-02T03:04:05Z ", "INFO 2026-01-02T03:04:05Z " + full},
	} {
		if out := redactLog(t, strings.NewReader(c.prefix+full+"\n"), identity); out != c.want+"\n" {
			t.Errorf("prefix %q: output = %q, want %q", c.prefix, out, c.want+"\n")
		}
	}
}

// A blank line in the rest of a block that reached a limit must not end the
// redaction of that block.
func TestLogStreamBlankLineAfterLimit(t *testing.T) {
	const begin, end = "-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"
	body := randomLongKeyLines(t, 260)
	lines := append(append(append([]string{}, body[:220]...), "", " "), body[220:]...)
	input := "starting\n" + begin + "\n" + strings.Join(lines, "\n") + "\n" + end + "\nready\n"
	out := redactLog(t, strings.NewReader(input), testRedact)
	wantNoLine(t, out, body)
	if strings.Count(out, incompleteKeyMarker+"\n") != 1 {
		t.Errorf("the output does not have one marker: %.200q", out)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("the output has a key header: %.200q", out)
	}
	if !strings.HasPrefix(out, "starting\n") || !strings.HasSuffix(out, "\nready\n") {
		t.Errorf("the lines around the key block changed: %.200q", out)
	}
}

func TestLogStreamKeyBlockStreamEnd(t *testing.T) {
	block, keyLines := testKey(t)
	partial := block[:strings.Index(block, keyLines[5])+30]

	out := redactLog(t, strings.NewReader("starting\n"+partial), testRedact)
	if want := "starting\n" + incompleteKeyMarker + "\n"; out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("output = %q, want %q", out, want)
	}

	// A read error ends the stream. The marker arrives before the error.
	readErr := errors.New("upstream read failed")
	resp := logResponse(io.MultiReader(strings.NewReader("starting\n"+partial), iotest.ErrReader(readErr)))
	if err := RedactLogStream(resp, nil, testRedact); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	if !errors.Is(err, readErr) {
		t.Errorf("read error = %v, want %v", err, readErr)
	}
	if want := "starting\n" + incompleteKeyMarker + "\n"; string(data) != want {
		wantNoLine(t, string(data), keyLines)
		t.Errorf("output = %q, want %q", data, want)
	}

	// The upstream closes the connection inside the block.
	s := logSession(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "starting\n"+partial)
		flush(w)
		panic(http.ErrAbortHandler)
	})
	data, err = io.ReadAll(openLog(t, s).Body)
	if err == nil {
		t.Error("the agent got a complete response after the upstream closed the connection")
	}
	if want := "starting\n" + incompleteKeyMarker + "\n"; string(data) != want {
		wantNoLine(t, string(data), keyLines)
		t.Errorf("output = %q, want %q", data, want)
	}
}

func TestLogStreamDisconnect(t *testing.T) {
	block, keyLines := testKey(t)
	partial := block[:strings.Index(block, keyLines[5])+30]
	upstreamDone := make(chan struct{})
	s := logSession(t, func(w http.ResponseWriter, r *http.Request) {
		defer close(upstreamDone)
		_, _ = io.WriteString(w, "starting\n"+partial)
		flush(w)
		<-r.Context().Done()
	})

	resp := openLog(t, s)
	got := make([]byte, 4096)
	n, err := io.ReadFull(resp.Body, got[:len("starting\n")])
	if err != nil {
		t.Fatalf("read the first line: %v", err)
	}
	// Nothing of the held block arrives while the stream is open.
	more := make(chan int, 1)
	go func() {
		m, _ := resp.Body.Read(got[n:])
		more <- m
	}()
	select {
	case m := <-more:
		t.Fatalf("the agent got %q inside the key block", got[n:n+m])
	case <-time.After(300 * time.Millisecond):
	}

	_ = resp.Body.Close()
	select {
	case <-upstreamDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the upstream request is still open after the agent disconnected")
	}
	n += <-more
	// The drop marker for the held block can arrive before the close takes
	// effect. No line of the key may arrive.
	out := strings.TrimPrefix(string(got[:n]), "starting\n")
	wantNoLine(t, out, keyLines)
	// One Read can return only part of the marker.
	if !strings.HasPrefix(incompleteKeyMarker+"\n", out) {
		t.Errorf("the agent got %q after the first line", out)
	}
}

func TestLogStreamKeyTail(t *testing.T) {
	_, keyLines := testKey(t)
	redacted := func(n int) string { return strings.Repeat(logPlaceholder+"\n", n) }

	// kubectl logs --tail starts at the third body line of the key.
	tail := keyLines[3:]
	input := "starting\n" + strings.Join(tail, "\n") + "\nready\n"
	out := redactLog(t, strings.NewReader(input), testRedact)
	wantNoLine(t, out, keyLines)
	if want := "starting\n" + redacted(len(tail)) + "ready\n"; out != want {
		t.Errorf("output = %q, want %q", out, want)
	}

	// The stream ends inside the key.
	input = strings.Join(keyLines[3:6], "\n")
	out = redactLog(t, strings.NewReader(input), testRedact)
	if want := strings.TrimSuffix(redacted(3), "\n"); out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("output = %q, want %q", out, want)
	}

	// The short last line and the END line arrive with no full line before
	// them. The proxy cannot tell the short line from other text.
	short, endLine := keyLines[len(keyLines)-2], keyLines[len(keyLines)-1]
	out = redactLog(t, strings.NewReader(short+"\n"+endLine+"\nready\n"), func(s string) string { return s })
	if want := short + "\n" + endLine + "\nready\n"; out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
}

func TestLogStreamBase64Lines(t *testing.T) {
	full := randomKeyLine(t)
	identity := func(s string) string { return s }
	const r = logPlaceholder
	cases := []struct {
		name        string
		input, want []string
	}{
		{"63 characters", []string{full[:63]}, []string{full[:63]}},
		{"65 characters", []string{full + "A"}, []string{full + "A"}},
		{"76 characters", []string{full + full[:12]}, []string{full + full[:12]}},
		{"64 characters with a prefix", []string{"sha256:" + full[:57], "key=" + full}, []string{"sha256:" + full[:57], "key=" + full}},
		{"64 characters with a space", []string{full[:30] + " " + full[:33]}, []string{full[:30] + " " + full[:33]}},
		{"64 characters with padding", []string{full[:62] + "=="}, []string{full[:62] + "=="}},
		{"short line alone", []string{"aGVsbG8gd29ybGQ=", "done"}, []string{"aGVsbG8gd29ybGQ=", "done"}},
		{"END CERTIFICATE alone", []string{"-----END CERTIFICATE-----"}, []string{"-----END CERTIFICATE-----"}},
		{"64 characters", []string{"a", full, "b."}, []string{"a", r, "b."}},
		{"64 characters, short line, END line", []string{full, full, "aGVsbG8=", "-----END CERTIFICATE-----", "b"}, []string{r, r, r, r, "b"}},
		{"a word is a short base64 line", []string{full, "ready", "ready"}, []string{r, r, "ready"}},
		{"64 characters, END line", []string{full, "-----END EC PRIVATE KEY-----", "-----END CERTIFICATE-----"}, []string{r, r, "-----END CERTIFICATE-----"}},
		{"one short line only", []string{full, "aGVsbG8=", "aGVsbG8=", "b"}, []string{r, r, "aGVsbG8=", "b"}},
		{"64 characters after a short line", []string{full, "aGVsbG8=", full, "b."}, []string{r, r, r, "b."}},
		{"normal line ends the key", []string{full, "ready.", "aGVsbG8=", "-----END CERTIFICATE-----"}, []string{r, "ready.", "aGVsbG8=", "-----END CERTIFICATE-----"}},
		{"62 characters with padding ends the key body", []string{full, full[:62] + "==", "aGVsbG8="}, []string{r, r, "aGVsbG8="}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, newline := range []string{"\n", "\r\n"} {
				input := strings.Join(c.input, newline) + newline
				want := strings.Join(c.want, newline) + newline
				if out := redactLog(t, strings.NewReader(input), identity); out != want {
					t.Errorf("output = %q, want %q", out, want)
				}
			}
		})
	}
}

func TestLogStreamLongLine(t *testing.T) {
	first, second := randomAWSKeyID(t), randomAWSKeyID(t)
	const filler = "the worker wrote one more record. "
	var line strings.Builder
	line.WriteString("start key=" + first + " ")
	// The read limit cuts the second key in two.
	for line.Len() < maxLogLine+lineOverlap-len(second)/2 {
		line.WriteString(filler[:min(len(filler), maxLogLine+lineOverlap-len(second)/2-line.Len())])
	}
	line.WriteString(second)
	for line.Len() < 3<<20 {
		line.WriteString(filler)
	}

	// The detector needs about 20 seconds for a line of this size under the
	// race detector, so this test matches the key format only.
	keyID := regexp.MustCompile(`AKIA[A-Z2-7]{16}`)
	redact := func(s string) string { return keyID.ReplaceAllString(s, "[REDACTED:aws-access-key-id]") }
	out := redactLog(t, strings.NewReader(line.String()+"\nready\n"), redact)
	long, rest, _ := strings.Cut(out, "\n")
	if rest != "ready\n" {
		t.Errorf("the line after the long line is %.100q", rest)
	}
	if len(long) > maxLogLine {
		t.Errorf("the long line has %d bytes after redaction, want at most %d", len(long), maxLogLine)
	}
	if len(long) < maxLogLine/2 {
		t.Errorf("the long line has only %d bytes after redaction", len(long))
	}
	if !strings.HasPrefix(long, "start key=[REDACTED") || !strings.HasSuffix(long, truncatedMarker) {
		t.Errorf("the long line is %.60q ... %q", long, long[max(0, len(long)-60):])
	}
	if strings.Contains(long, first) || strings.Contains(long, second[:6]) {
		t.Error("the long line contains a generated key or the start of one")
	}
}

func TestLogStreamLineCap(t *testing.T) {
	// The redacted line is longer than the input line.
	double := func(s string) string {
		if len(s) > 100 {
			return s + s
		}
		return s
	}
	out := redactLog(t, strings.NewReader(strings.Repeat("a", 600<<10)+"\nready\n"), double)
	long, rest, _ := strings.Cut(out, "\n")
	if len(long) != maxLogLine || !strings.HasSuffix(long, truncatedMarker) || rest != "ready\n" {
		t.Errorf("got a line of %d bytes that ends in %q, then %q", len(long), long[max(0, len(long)-30):], rest)
	}

	// A line of exactly the cap passes whole.
	identity := func(s string) string { return s }
	exact := strings.Repeat("b", maxLogLine)
	if out := redactLog(t, strings.NewReader(exact+"\n"), identity); out != exact+"\n" {
		t.Errorf("a line of %d bytes changed: got %d bytes", maxLogLine, len(out))
	}

	// The cut does not split a UTF-8 sequence, and a long last line with no
	// newline gets none.
	for _, size := range []int{maxLogLine + 1, maxLogLine + lineOverlap + 1, 3 << 20} {
		out := redactLog(t, strings.NewReader("x"+strings.Repeat("é", size/2)), identity)
		if len(out) > maxLogLine || len(out) < maxLogLine-4 || !utf8.ValidString(out) || !strings.HasSuffix(out, "é"+truncatedMarker) {
			t.Errorf("input of %d bytes: got %d bytes, valid UTF-8 %v, end %q", size, len(out), utf8.ValidString(out), out[max(0, len(out)-30):])
		}
	}
}

func TestLogStreamLastPartialLine(t *testing.T) {
	secret := randomAWSKeyID(t)
	out := redactLog(t, strings.NewReader("starting\ntoken="+secret), testRedact)
	if strings.Contains(out, secret) || !strings.HasPrefix(out, "starting\ntoken=[REDACTED") || strings.HasSuffix(out, "\n") {
		t.Errorf("output = %q", out)
	}

	readErr := errors.New("upstream read failed")
	resp := logResponse(io.MultiReader(strings.NewReader("starting\ntoken="+secret), iotest.ErrReader(readErr)))
	if err := RedactLogStream(resp, nil, testRedact); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	if !errors.Is(err, readErr) {
		t.Errorf("read error = %v, want %v", err, readErr)
	}
	if string(data) != out {
		t.Errorf("output before the read error = %q, want %q", data, out)
	}

	if out := redactLog(t, strings.NewReader(""), testRedact); out != "" {
		t.Errorf("output of an empty log = %q", out)
	}
}

func TestLogStreamThroughSession(t *testing.T) {
	secret := randomAWSKeyID(t)
	block, keyLines := testKey(t)
	body := "starting\ntoken=" + secret + "\n" + block + "ready\n"
	s := logSession(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != podLogPath {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"kind":"Pod"}`)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = io.WriteString(w, body)
	})

	got := do(t, s, "GET", podLogPath)
	if got.code != http.StatusOK {
		t.Fatalf("status code = %d, want 200; body: %s", got.code, got.body)
	}
	wantAbsent(t, got, secret)
	wantNoLine(t, got.body, keyLines)
	if want := redactLog(t, strings.NewReader(body), testRedact); got.body != want {
		t.Errorf("body = %q, want %q", got.body, want)
	}
	if !strings.HasPrefix(got.body, "starting\ntoken=[REDACTED") || !strings.HasSuffix(got.body, "\nready\n") {
		t.Errorf("body = %q", got.body)
	}
	if cl := got.header.Get("Content-Length"); cl != "" {
		t.Errorf("Content-Length = %q, want none", cl)
	}

	// The test response stage rejects every other request, so a request that
	// is not a pod log request does not reach line redaction.
	wantStatus(t, do(t, s, "GET", "/api/v1/namespaces/payments/pods/web"), http.StatusBadGateway)
}

func TestRedactLogStreamRejects(t *testing.T) {
	resp := logResponse(strings.NewReader("line\n"))
	resp.Header.Set("Content-Encoding", "gzip")
	if err := RedactLogStream(resp, nil, testRedact); err == nil {
		t.Error("a response with a content encoding was accepted")
	}
	if err := RedactLogStream(logResponse(strings.NewReader("line\n")), nil, nil); err == nil {
		t.Error("a nil redact function was accepted")
	}
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestLogStreamCloseClosesUpstream(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader("line\n")}
	resp := &http.Response{Header: http.Header{"Content-Length": {"5"}}, ContentLength: 5, Body: body}
	if err := RedactLogStream(resp, nil, testRedact); err != nil {
		t.Fatal(err)
	}
	if resp.ContentLength != -1 || resp.Header.Get("Content-Length") != "" {
		t.Errorf("ContentLength = %d, header %q", resp.ContentLength, resp.Header.Get("Content-Length"))
	}
	if err := resp.Body.Close(); err != nil || !body.closed {
		t.Errorf("Close: err %v, upstream closed %v", err, body.closed)
	}
}

// randomBase64Lines returns n lines of the given number of random base64
// characters.
func randomBase64Lines(t *testing.T, n, length int) []string {
	t.Helper()
	lines := make([]string, n)
	for i := range lines {
		b := make([]byte, length)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		lines[i] = base64.StdEncoding.EncodeToString(b)[:length]
	}
	return lines
}

// With limitBytes, the API server can cut the last line inside a secret. The
// cut secret does not match its detection rule, so the line must not pass.
func TestLogStreamLimitBytes(t *testing.T) {
	secret := randomAWSKeyID(t)
	cut := "starting\ntoken=" + secret[:len(secret)-1]
	limit := url.Values{"limitBytes": {strconv.Itoa(len(cut))}}

	out := redactLogQuery(t, strings.NewReader(cut), limit, testRedact)
	if want := "starting\n" + incompleteLineMarker; out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	// The parameter name can have another letter case.
	out = redactLogQuery(t, strings.NewReader(cut), url.Values{"LIMITBYTES": {"10"}}, testRedact)
	if want := "starting\n" + incompleteLineMarker; out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	// A complete last line passes through the redactor.
	out = redactLogQuery(t, strings.NewReader("starting\ntoken="+secret+"\n"), limit, testRedact)
	if strings.Contains(out, secret) || !strings.HasPrefix(out, "starting\ntoken=[REDACTED") || !strings.HasSuffix(out, "\n") {
		t.Errorf("output = %q", out)
	}
	// Inside a held key block, the block marker replaces the cut line.
	block, keyLines := testKey(t)
	out = redactLogQuery(t, strings.NewReader("starting\n"+block[:len(block)/2]), limit, testRedact)
	if want := "starting\n" + incompleteKeyMarker + "\n"; out != want {
		wantNoLine(t, out, keyLines)
		t.Errorf("output = %q, want %q", out, want)
	}

	// Through a session, the response stage passes the query of the request.
	s := logSession(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, cut)
	})
	got := do(t, s, "GET", podLogPath+"?limitBytes="+strconv.Itoa(len(cut)))
	if want := "starting\n" + incompleteLineMarker; got.code != http.StatusOK || got.body != want {
		t.Errorf("status code %d, body %q, want %q", got.code, got.body, want)
	}
}

// OpenSSH private keys wrap the body at 70 characters. kubectl logs --tail
// can start inside such a key.
func TestLogStreamOpenSSHKeyTail(t *testing.T) {
	identity := func(s string) string { return s }
	body := randomLongKeyLines(t, 6)
	short := randomBase64Lines(t, 1, 30)[0]
	input := "starting\n" + strings.Join(body, "\n") + "\n" + short + "\n-----END OPENSSH PRIVATE KEY-----\nready\n"
	out := redactLog(t, strings.NewReader(input), identity)
	if want := "starting\n" + strings.Repeat(logPlaceholder+"\n", len(body)+2) + "ready\n"; out != want {
		wantNoLine(t, out, append(body, short))
		t.Errorf("output = %q, want %q", out, want)
	}
}

// Key body lines with white space around them still count as key lines.
func TestLogStreamIndentedKeyLines(t *testing.T) {
	identity := func(s string) string { return s }
	body := randomLongKeyLines(t, 4)
	var input strings.Builder
	for _, line := range body {
		input.WriteString("    " + line + "  \n")
	}
	input.WriteString("ready.\n")
	out := redactLog(t, strings.NewReader(input.String()), identity)
	if want := strings.Repeat("    "+logPlaceholder+"\n", len(body)) + "ready.\n"; out != want {
		wantNoLine(t, out, body)
		t.Errorf("output = %q, want %q", out, want)
	}
}

// After a held block reaches a limit, a line that is not base64 must not end
// the protection of the rest of the block. The body lines have 76 characters,
// so the key line rule does not match them.
func TestLogStreamDroppedBlockDiagnosticLine(t *testing.T) {
	const begin, end = "-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"
	identity := func(s string) string { return s }
	body := randomBase64Lines(t, 260, 76)
	lines := append(append(append([]string{}, body[:220]...), "rotation: continuing", "-----END CERTIFICATE-----"), body[220:]...)
	// The last body line has trailing spaces.
	lines[len(lines)-1] += "  "
	input := "starting\n" + begin + "\n" + strings.Join(lines, "\n") + "\n" + end + "\nready\n"
	out := redactLog(t, strings.NewReader(input), identity)
	wantNoLine(t, out, body)
	if strings.Count(out, incompleteKeyMarker+"\n") != 1 {
		t.Errorf("the output does not have one marker: %.200q", out)
	}
	if !strings.Contains(out, "\nrotation: continuing\n") || !strings.HasSuffix(out, "\n"+logPlaceholder+"\nready\n") {
		t.Errorf("output ends in %q", out[max(0, len(out)-300):])
	}
}

// A complete one-line key block inside a held block must not end the hold of
// the outer block.
func TestLogStreamInlineBlockInsideHeldBlock(t *testing.T) {
	const begin, end = "-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"
	identity := func(s string) string { return s }
	body := randomBase64Lines(t, 8, 76)
	for _, inner := range []string{
		"-----BEGIN RSA PRIVATE KEY----- " + randomKeyLine(t) + " -----END RSA PRIVATE KEY-----",
		begin + " " + randomKeyLine(t) + " " + end,
	} {
		lines := append(append(append([]string{}, body[:3]...), inner), body[3:]...)
		input := "starting\n" + begin + "\n" + strings.Join(lines, "\n") + "\n" + end + "\nready\n"
		for _, redact := range []func(string) string{testRedact, identity} {
			out := redactLog(t, strings.NewReader(input), redact)
			wantNoLine(t, out, body)
			if want := "starting\n" + logPlaceholder + "\nready\n"; out != want {
				t.Errorf("output = %q, want %q", out, want)
			}
		}
	}
}

// An END header with another label after the BEGIN header on the same line
// must not stop the hold.
func TestLogStreamInlineEndHeaderOfAnotherLabel(t *testing.T) {
	const end = "-----END OPENSSH PRIVATE KEY-----"
	identity := func(s string) string { return s }
	body := randomBase64Lines(t, 8, 76)
	input := "starting\n-----BEGIN OPENSSH PRIVATE KEY----- -----END RSA PRIVATE KEY-----\n" +
		strings.Join(body, "\n") + "\n" + end + "\nready\n"
	for _, redact := range []func(string) string{testRedact, identity} {
		out := redactLog(t, strings.NewReader(input), redact)
		wantNoLine(t, out, body)
		if want := "starting\n" + logPlaceholder + "\nready\n"; out != want {
			t.Errorf("output = %q, want %q", out, want)
		}
	}
}

// An END header and a BEGIN header on one line after key lines from --tail
// start the hold of the second block.
func TestLogStreamEndAndBeginAfterKeyTail(t *testing.T) {
	identity := func(s string) string { return s }
	tail := randomLongKeyLines(t, 3)
	body := randomBase64Lines(t, 6, 76)
	input := strings.Join(tail, "\n") + "\n-----END OPENSSH PRIVATE KEY----- -----BEGIN RSA PRIVATE KEY-----\n" +
		strings.Join(body, "\n") + "\n-----END RSA PRIVATE KEY-----\nready\n"
	out := redactLog(t, strings.NewReader(input), identity)
	wantNoLine(t, out, append(tail, body...))
	if want := strings.Repeat(logPlaceholder+"\n", len(tail)+1) + "ready\n"; out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
}

// fixtureSecrets fills the placeholders of a pod log fixture. A
// {{PRIVATE_KEY}} line becomes the lines of the key, each with the timestamp
// of the placeholder line.
func fixtureSecrets(t *testing.T, fixture string, secrets map[string]string, keyLines []string) string {
	t.Helper()
	var sb strings.Builder
	for line := range strings.SplitSeq(fixture, "\n") {
		timestamp, payload := splitTimestamp(line)
		if payload == "{{PRIVATE_KEY}}" {
			for i, key := range keyLines {
				if i > 0 {
					sb.WriteString("\n")
				}
				sb.WriteString(timestamp + key)
			}
		} else {
			for name, value := range secrets {
				line = strings.ReplaceAll(line, "{{"+name+"}}", value)
			}
			sb.WriteString(line)
		}
		sb.WriteString("\n")
	}
	out := strings.TrimSuffix(sb.String(), "\n")
	if strings.Contains(out, "{{") {
		t.Fatal("the fixture has a placeholder with no value")
	}
	return out
}

// The fixtures have the form of kubectl logs output from the API server, with
// and without --timestamps. The test adds the secrets.
func TestLogStreamFixtures(t *testing.T) {
	_, keyLines := testKey(t)
	secrets := map[string]string{"AWS_ACCESS_KEY_ID": randomAWSKeyID(t)}
	for _, c := range []struct{ file, query string }{
		{"testdata/podlog.txt", ""},
		{"testdata/podlog-timestamps.txt", "?timestamps=true"},
	} {
		t.Run(c.file, func(t *testing.T) {
			fixture, err := os.ReadFile(c.file)
			if err != nil {
				t.Fatal(err)
			}
			input := fixtureSecrets(t, string(fixture), secrets, keyLines)
			s := logSession(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, input)
			})
			got := do(t, s, "GET", podLogPath+c.query)
			if got.code != http.StatusOK {
				t.Fatalf("status code = %d, body %q", got.code, got.body)
			}
			wantAbsent(t, got, secrets["AWS_ACCESS_KEY_ID"])
			wantNoLine(t, got.body, keyLines[1:len(keyLines)-1])
			if strings.Contains(got.body, "PRIVATE KEY") {
				t.Errorf("the output has a key header: %q", got.body)
			}
			// The lines that the detector does not change pass whole. The
			// detector rewrites JSON lines and IP addresses.
			outLines := strings.Split(got.body, "\n")
			for line := range strings.SplitSeq(string(fixture), "\n") {
				if strings.Contains(line, "{{") || testRedact(line) != line {
					continue
				}
				if !slices.Contains(outLines, line) {
					t.Errorf("the output does not have the line %q", line)
				}
			}
		})
	}
}

// A block that has no END line must not let a later key block pass line by
// line.
func TestLogStreamKeyAfterDroppedBlock(t *testing.T) {
	_, keyLines := testKey(t)
	filler := make([]string, maxHeldLines+5)
	for i := range filler {
		filler[i] = "worker " + strconv.Itoa(i) + " started"
	}
	cases := []struct {
		name  string
		begin string
		body  []string
	}{
		{"line limit", "-----BEGIN PRIVATE KEY-----", filler},
		{"byte limit", "-----BEGIN PRIVATE KEY-----", []string{strings.Repeat("x", maxHeldBytes+1)}},
		{"same block type", "-----BEGIN RSA PRIVATE KEY-----", filler},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var input strings.Builder
			input.WriteString("starting\n" + c.begin + "\n" + strings.Join(c.body, "\n") + "\n")
			prefixed := make([]string, len(keyLines))
			for i, line := range keyLines {
				prefixed[i] = "web.1 | " + line
				input.WriteString(prefixed[i] + "\n")
			}
			input.WriteString("server ready\n")
			out := redactLog(t, strings.NewReader(input.String()), testRedact)
			wantNoLine(t, out, keyLines[1:len(keyLines)-1])
			wantNoLine(t, out, prefixed)
			if strings.Contains(out, keyLines[0]) {
				t.Errorf("the output has the BEGIN header of the second key: %.200q", out)
			}
			if !strings.HasPrefix(out, "starting\n") || !strings.HasSuffix(out, "\nserver ready\n") {
				t.Errorf("the lines around the key blocks changed: %.200q", out[max(0, len(out)-300):])
			}
		})
	}
}

func TestLogStreamDroppedBlockStaysOpenAfterLaterBlock(t *testing.T) {
	_, keyLines := testKey(t)
	raw := make([]byte, 57)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	body := base64.StdEncoding.EncodeToString(raw)
	filler := strings.Repeat("worker started\n", maxHeldLines+5)
	cases := []struct{ name, later string }{
		{"later block completes", strings.Join(keyLines, "\n")},
		{"later block hits the limit", "-----BEGIN RSA PRIVATE KEY-----\n" + filler},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			input := "-----BEGIN PRIVATE KEY-----\n" + filler + c.later + "\n" + body + "\n"
			out := redactLog(t, strings.NewReader(input), testRedact)
			wantNoLine(t, out, []string{body})
		})
	}
}
