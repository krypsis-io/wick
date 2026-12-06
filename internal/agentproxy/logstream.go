package agentproxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// maxLogLine is the largest line that the agent receives, without the
	// line terminator.
	maxLogLine = 1 << 20
	// lineOverlap is how far past maxLogLine the proxy reads a line. A secret
	// that the read limit cuts is not detected. It sits in the last bytes of
	// the text, and the proxy drops those bytes.
	lineOverlap = 64 << 10
	// A held private key block has at most this size and this many lines,
	// with its BEGIN line.
	maxHeldBytes = 64 << 10
	maxHeldLines = 200

	keyLineLength = 64

	logPlaceholder      = "[REDACTED]"
	incompleteKeyMarker = "[REDACTED: incomplete private key block]"
	truncatedMarker     = " [wick: line truncated]"
)

var (
	// keyBegin is the header of the private-key rule in
	// detect/patterns/gitleaks.toml.
	keyBegin = regexp.MustCompile(`(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----`)
	keyEnd   = regexp.MustCompile(`(?i)-----END[ A-Z0-9_-]{0,100}KEY(?: BLOCK)?-----`)
	// anyEnd also matches the END line of a certificate. After base64 lines
	// with no BEGIN line, the proxy cannot tell which block the lines are from.
	anyEnd = regexp.MustCompile(`(?i)-----END[ A-Z0-9_-]{0,100}-----`)
	// logTimestamp is the prefix that the kubelet adds to each line when the
	// request has timestamps=true.
	logTimestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2}) `)
)

// IsPodLog reports whether req reads the log of a pod. The response stage
// must pass such a response to RedactLogStream and must not decode it.
func IsPodLog(req *Request) bool {
	return req != nil && req.IsResource && req.Verb == "get" &&
		req.Group == "" && req.Version == "v1" && req.Namespace != "" &&
		req.Resource == "pods" && req.Name != "" && req.Subresource == "log"
}

// RedactLogStream replaces the body of a pod log response with a reader that
// redacts the log line by line. The reader gives out each line when the line
// is complete, and does not wait for later lines. Closing the body closes the
// upstream body. redact has the type of Config.Redact.
//
// It applies to every status code. An error on a log request has a one-line
// JSON body, which goes through the same redaction.
func RedactLogStream(resp *http.Response, redact func(string) string) error {
	if redact == nil {
		return errors.New("a redact function is required")
	}
	// The line rules need the plain text of the log.
	if len(resp.Header.Values("Content-Encoding")) > 0 {
		return errors.New("the pod log response has a content encoding")
	}
	if resp.Body == nil {
		resp.Body = http.NoBody
	}
	resp.Body = &logBody{
		upstream: resp.Body,
		reader:   bufio.NewReaderSize(resp.Body, 32<<10),
		redact:   redact,
	}
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	return nil
}

type logState int

const (
	// logNormal: each line goes through the redactor.
	logNormal logState = iota
	// logHold: the lines since a BEGIN line wait for the END line.
	logHold
	// logKeyTail: the last line had exactly 64 base64 characters.
	logKeyTail
	// logKeyTailEnd: the short last line of a key body has passed. Only an
	// END line can still belong to the key.
	logKeyTailEnd
	// logDroppedTail: a held block reached a limit. Its other lines can
	// have any length.
	logDroppedTail
)

// logBody reads log lines from the upstream and returns redacted lines. It
// runs in the goroutine of the caller of Read, so nothing remains when the
// caller stops.
type logBody struct {
	upstream io.Closer
	reader   *bufio.Reader
	redact   func(string) string

	state     logState
	held      []byte
	heldLines int
	// heldEnd is the END header of the held block, in upper case.
	heldEnd string

	line []byte
	out  []byte
	sent int
	// err is the end of the stream. Read returns it after the bytes in out.
	err error
}

func (b *logBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for b.sent == len(b.out) {
		if b.err != nil {
			return 0, b.err
		}
		b.out, b.sent = b.out[:0], 0
		if cap(b.out) > lineOverlap {
			b.out = nil
		}
		b.next()
		// Lines that have already arrived go out in the same Read. This does
		// not wait for the upstream.
		for b.err == nil && len(b.out) < len(p) && b.lineBuffered() {
			b.next()
		}
	}
	n := copy(p, b.out[b.sent:])
	b.sent += n
	return n, nil
}

func (b *logBody) Close() error {
	return b.upstream.Close()
}

func (b *logBody) lineBuffered() bool {
	buffered, _ := b.reader.Peek(b.reader.Buffered())
	return bytes.IndexByte(buffered, '\n') >= 0
}

// next reads one line and adds its redacted form, if any, to b.out.
func (b *logBody) next() {
	line, terminator, truncated, err := b.readLine()
	if line != "" || terminator != "" {
		b.process(line, terminator, truncated)
	}
	if err != nil {
		if b.state == logHold {
			b.dropHeld()
		}
		b.err = err
	}
}

// readLine returns the next line without its terminator. It keeps at most
// maxLogLine+lineOverlap bytes of the line and skips the rest. The terminator
// is empty for a last line that has none.
func (b *logBody) readLine() (line, terminator string, truncated bool, err error) {
	const limit = maxLogLine + lineOverlap
	b.line = b.line[:0]
	defer func() {
		if cap(b.line) > lineOverlap {
			b.line = nil
		}
	}()
	for {
		chunk, readErr := b.reader.ReadSlice('\n')
		complete := readErr == nil
		if complete {
			chunk = chunk[:len(chunk)-1]
		}
		if room := limit - len(b.line); len(chunk) > room {
			chunk = chunk[:room]
			truncated = true
		}
		b.line = append(b.line, chunk...)
		switch {
		case complete:
			terminator = "\n"
			if n := len(b.line); n > 0 && b.line[n-1] == '\r' && !truncated {
				b.line = b.line[:n-1]
				terminator = "\r\n"
			}
			return string(b.line), terminator, truncated, nil
		case errors.Is(readErr, bufio.ErrBufferFull):
			continue
		default:
			return string(b.line), "", truncated, readErr
		}
	}
}

func (b *logBody) process(line, terminator string, truncated bool) {
	if b.state == logHold {
		b.hold(line, terminator, truncated)
		return
	}
	// The key line rules apply to the text after the timestamp. The timestamp
	// stays in the output.
	timestamp, payload := splitTimestamp(line)
	redacted := timestamp + logPlaceholder

	switch b.state {
	case logKeyTail:
		switch {
		case isKeyLine(payload):
			b.emit(redacted, terminator, false)
			return
		case isBase64Line(payload) && len(payload) <= keyLineLength:
			b.state = logKeyTailEnd
			b.emit(redacted, terminator, false)
			return
		}
		if b.endLine(payload, redacted, terminator) {
			return
		}
	case logKeyTailEnd:
		if b.endLine(payload, redacted, terminator) {
			return
		}
	case logDroppedTail:
		// A blank line inside the block does not end it.
		if strings.TrimSpace(payload) == "" {
			b.emit(line, terminator, false)
			return
		}
		if isBase64Line(payload) {
			b.emit(redacted, terminator, false)
			return
		}
		if b.endLine(payload, redacted, terminator) {
			return
		}
	}

	b.state = logNormal
	if isKeyLine(payload) {
		b.state = logKeyTail
		b.emit(redacted, terminator, false)
		return
	}
	if end := keyBlockEnd(line); end != "" {
		b.state, b.heldEnd = logHold, end
		b.hold(line, terminator, truncated)
		return
	}
	b.emit(b.redact(line), terminator, truncated)
}

// endLine redacts an END line that follows redacted key lines.
func (b *logBody) endLine(payload, redacted, terminator string) bool {
	if !strings.Contains(payload, "-----") || !anyEnd.MatchString(payload) {
		return false
	}
	b.state = logNormal
	b.emit(redacted, terminator, false)
	return true
}

// hold adds a line to the held key block. The block goes to the redactor as
// one text when its END line arrives.
func (b *logBody) hold(line, terminator string, truncated bool) {
	dashes := strings.Contains(line, "-----")
	// The first line has no END header after its BEGIN header. An END header
	// before the BEGIN header belongs to earlier text and does not end the
	// block. An END header of another block type does not end the block
	// either, because the key body can continue after it.
	ends := b.heldLines > 0 && dashes && strings.Contains(strings.ToUpper(line), b.heldEnd)
	// A second BEGIN line means that the first block has no END line. The
	// redactor could take the second header as the end of the first block
	// and pass the second key body.
	if b.heldLines > 0 && dashes && keyBegin.MatchString(line) {
		b.dropHeld()
		b.process(line, terminator, truncated)
		return
	}
	if b.heldLines+1 > maxHeldLines || len(b.held)+len(line) > maxHeldBytes {
		b.dropHeld()
		if !ends {
			b.state = logDroppedTail
		}
		return
	}
	b.held = append(b.held, line...)
	b.heldLines++
	if !ends {
		b.held = append(b.held, terminator...)
		return
	}

	block := string(b.held)
	b.held, b.heldLines, b.state = b.held[:0], 0, logNormal
	redacted := b.redact(block)
	if keySurvives(block, redacted) {
		redacted = logPlaceholder
	}
	b.emit(redacted, terminator, false)
}

// dropHeld discards the held block and writes the marker in its place.
func (b *logBody) dropHeld() {
	b.held, b.heldLines, b.state = b.held[:0], 0, logNormal
	b.out = append(b.out, incompleteKeyMarker+"\n"...)
}

// emit adds one output line. truncated is true when the read limit cut the
// input line.
func (b *logBody) emit(text, terminator string, truncated bool) {
	if truncated {
		text = cutAtRune(text, len(text)-lineOverlap)
	}
	if truncated || len(text) > maxLogLine {
		text = cutAtRune(text, maxLogLine-len(truncatedMarker)) + truncatedMarker
	}
	b.out = append(b.out, text...)
	b.out = append(b.out, terminator...)
}

// cutAtRune returns at most the first n bytes of s, and does not cut a UTF-8
// sequence.
func cutAtRune(s string, n int) string {
	if n >= len(s) {
		return s
	}
	n = max(n, 0)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// keyBlockEnd returns the END header, in upper case, of the private key block
// that line opens. It returns "" when line has no private key BEGIN header, or
// has an END header after the BEGIN header.
func keyBlockEnd(line string) string {
	if !strings.Contains(line, "-----") {
		return ""
	}
	begins := keyBegin.FindAllStringIndex(line, -1)
	if len(begins) == 0 {
		return ""
	}
	last := begins[len(begins)-1]
	if keyEnd.MatchString(line[last[1]:]) {
		return ""
	}
	// One match can span two BEGIN headers, because the label can have dashes.
	const marker = "-----BEGIN"
	header := strings.ToUpper(line[last[0]:last[1]])
	return "-----END" + header[strings.LastIndex(header, marker)+len(marker):]
}

// splitTimestamp splits line after a Kubernetes log timestamp. The timestamp
// is empty when line does not start with one.
func splitTimestamp(line string) (timestamp, payload string) {
	if len(line) < 21 || line[4] != '-' || line[10] != 'T' {
		return "", line
	}
	n := len(logTimestamp.FindString(line))
	return line[:n], line[n:]
}

// keySurvives reports whether the redacted form of a key block still has a
// BEGIN header or a line of the key body.
func keySurvives(block, redacted string) bool {
	if keyBegin.MatchString(redacted) {
		return true
	}
	lines := strings.Split(block, "\n")
	if len(lines) < 3 {
		return false
	}
	for _, line := range lines[1 : len(lines)-1] {
		line = strings.TrimSpace(line)
		if line != "" && strings.Contains(redacted, line) {
			return true
		}
	}
	return false
}

// isKeyLine reports whether line is exactly 64 base64 characters, which is a
// full body line of a PEM block.
func isKeyLine(line string) bool {
	return len(line) == keyLineLength && base64Length(line) == keyLineLength
}

// isBase64Line reports whether line has only base64 characters, with at most
// two padding characters at the end.
func isBase64Line(line string) bool {
	n := base64Length(line)
	if n == 0 {
		return false
	}
	padding := line[n:]
	return padding == "" || padding == "=" || padding == "=="
}

// base64Length returns the number of base64 characters at the start of s.
func base64Length(s string) int {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
		default:
			return i
		}
	}
	return len(s)
}
