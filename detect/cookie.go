package detect

import (
	"regexp"
	"strings"
)

// CookieRuleID identifies cookie values in Cookie and Set-Cookie headers.
// Session cookie names are arbitrary (connect.sid, _gh_sess, AWSALB), so
// every value is redacted and the names are kept. A Cookie header holds many
// name=value pairs and a regex rule yields one secret per match, so this rule
// parses the header in code.
const CookieRuleID = "cookie-header"

// cookieMinLen skips short values such as theme=dark or lang=en. A value this
// short is too easy to guess to work as a session credential.
const cookieMinLen = 8

// cookieHeader matches up to the start of a Cookie or Set-Cookie header value:
// raw (Cookie: a=b), quoted or escaped in logfmt and JSON ("Cookie":"a=b"), in
// a JSON array or Python list ("Cookie":["a=b"]), and as a HAR
// {"name": "Cookie", "value": "a=b"} entry. Group 1 or 2 is set for
// Set-Cookie. Group 3 holds the delimiter that opens the value.
var cookieHeader = regexp.MustCompile(`(?i)(?:\b(set-)?cookie\\?["']?[ \t]{0,3}(?:=>|:=|=|:)|\\?"name\\?"[ \t]*:[ \t]*\\?"(set-)?cookie\\?"[ \t]*,[ \t]*\\?"value\\?"[ \t]*:)[ \t]{0,32}(\[?[ \t]*\\?["']?\[?)`)

// cookiePair matches one name=value pair at the start of the remaining header
// value. Group 2 holds a quoted value without its quotes, group 3 an unquoted
// one. Values stop at brackets so Go header dumps (Cookie:[a=b]) and wick's
// own [REDACTED] markers are not captured.
var cookiePair = regexp.MustCompile(`^[ \t]*([!#$%&*+.^_|~0-9A-Za-z-]+)[ \t]*=[ \t]*(?:"([^"\\;]*)"|([^;\s"'\x60\\,\[\]]*))[ \t]*`)

var cookiePlaceholder = regexp.MustCompile(`^(?:\$\{.*\}|\$[A-Za-z_]\w*|\{\{.*\}\}|<[^>]*>|[*•x.]+)$`)

// cookieAttributes are the Set-Cookie attribute names. A name=value pair after
// a comma in Set-Cookie with one of these names is an attribute, not a cookie.
var cookieAttributes = map[string]bool{
	"path": true, "domain": true, "expires": true, "max-age": true,
	"secure": true, "httponly": true, "samesite": true, "partitioned": true,
	"priority": true, "version": true, "comment": true,
}

// headerEnd describes where a header value ends: at a closing quote or
// bracket, or at the end of the line when closer is 0. escaped is set when
// the value sits in escaped JSON, so the closing quote is \".
type headerEnd struct {
	closer  byte
	escaped bool
}

func newHeaderEnd(open string) headerEnd {
	switch {
	case strings.IndexByte(open, '"') >= 0:
		return headerEnd{closer: '"', escaped: strings.IndexByte(open, '\\') >= 0}
	case strings.IndexByte(open, '\'') >= 0:
		return headerEnd{closer: '\''}
	case strings.IndexByte(open, '[') >= 0:
		return headerEnd{closer: ']'}
	}
	return headerEnd{}
}

// enclosingQuote returns the end of a header value that starts inside a
// quoted string, such as logfmt headers="Cookie: a=b", where the opening
// quote comes before the header name. start is the index of the header name.
func enclosingQuote(line string, start int) headerEnd {
	if start == 0 {
		return headerEnd{}
	}
	switch q := line[start-1]; q {
	case '"':
		return headerEnd{closer: q, escaped: start > 1 && line[start-2] == '\\'}
	case '\'':
		return headerEnd{closer: q}
	}
	return headerEnd{}
}

// nextElement returns the start of the next string in a JSON array or Python
// list after the closing quote of the previous one at stop, or -1, and where
// that string ends. A Python list can use a different quote for each element.
func nextElement(line string, stop int, e headerEnd) (int, headerEnd) {
	i := stop + 1
	if e.escaped {
		i++
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != ',' {
		return -1, e
	}
	i++
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if e.escaped {
		if i >= len(line) || line[i] != '\\' {
			return -1, e
		}
		i++
	}
	if i >= len(line) || (line[i] != '"' && line[i] != '\'') || (e.escaped && line[i] != e.closer) {
		return -1, e
	}
	e.closer = line[i]
	return i + 1, e
}

// Separators that start the next cookie in a header value.
const (
	sepSemicolon    = iota // Cookie: a=b; c=d
	sepComma               // folded Set-Cookie: a=b; Path=/, c=d
	sepCommaOrSpace        // Set-Cookie in a Go header dump: [a=b; Path=/ c=d]
)

func isSep(kind int, c byte) bool {
	switch kind {
	case sepSemicolon:
		return c == ';'
	case sepComma:
		return c == ','
	}
	return c == ',' || c == ' ' || c == '\t'
}

// next scans line from pos for a separator of the given kind. It returns the
// separator index, or -1 when the header value ends first, and the index
// where the scan stopped. Escaped quotes inside the value, such as
// JSON-shaped cookie values, do not end it.
func (e headerEnd) next(line string, pos, kind int) (sep, stop int) {
	for i := pos; i < len(line); i++ {
		c := line[i]
		if c == '\\' && e.closer != ']' {
			n := 0
			for i+n < len(line) && line[i+n] == '\\' {
				n++
			}
			if n%2 == 0 {
				i += n - 1
				continue
			}
			if e.escaped && n == 1 && i+1 < len(line) && line[i+1] == e.closer {
				return -1, i
			}
			i += n
			continue
		}
		if e.closer != 0 && c == e.closer {
			return -1, i
		}
		if isSep(kind, c) {
			return i, i
		}
	}
	return -1, len(line)
}

type scanKey struct {
	end  headerEnd
	kind int
}

type scanResult struct {
	start, sep, stop int
}

// scanner caches the last scan for each kind of header value. Headers on a
// line are visited left to right, so a later scan that starts inside an
// earlier one has the same result. This keeps a line with many headers and no
// separator linear.
type scanner struct {
	line string
	last map[scanKey]scanResult
}

func (s *scanner) next(e headerEnd, pos, kind int) (sep, stop int) {
	k := scanKey{e, kind}
	if r, ok := s.last[k]; ok && pos >= r.start && pos <= r.stop && (r.sep < 0 || pos <= r.sep) {
		return r.sep, r.stop
	}
	sep, stop = e.next(s.line, pos, kind)
	if s.last == nil {
		s.last = make(map[scanKey]scanResult)
	}
	s.last[k] = scanResult{start: pos, sep: sep, stop: stop}
	return sep, stop
}

// matchCookies returns a finding for each cookie value in the Cookie and
// Set-Cookie headers on line.
func (d *Detector) matchCookies(line string, lineNum int) []Finding {
	if d.disabled[CookieRuleID] {
		return nil
	}
	var findings []Finding
	// pair parses a cookie at pos. It returns the end of the pair before any
	// trailing blanks, or -1 when no pair parses there or the name is a
	// Set-Cookie attribute. The blanks are kept because a space separates
	// values in a Go header dump.
	pair := func(pos int, end headerEnd, skipAttributes bool) int {
		m := cookiePair.FindStringSubmatchIndex(line[pos:])
		if m == nil {
			return -1
		}
		// Inside a double-quoted string a bare quote ends the header value, so
		// it cannot open a quoted cookie value.
		if m[4] >= 0 && end.closer == '"' {
			return -1
		}
		if skipAttributes && cookieAttributes[strings.ToLower(line[pos+m[2]:pos+m[3]])] {
			return -1
		}
		vs, ve := m[4], m[5]
		if vs < 0 {
			vs, ve = m[6], m[7]
		}
		if val := line[pos+vs : pos+ve]; len(val) >= cookieMinLen &&
			!cookiePlaceholder.MatchString(val) && !replacementMarker.MatchString(val) {
			findings = append(findings, Finding{
				Category: "secret",
				RuleID:   CookieRuleID,
				Value:    val,
				Start:    pos + vs,
				End:      pos + ve,
				Line:     lineNum,
			})
		}
		p := pos + m[1]
		for line[p-1] == ' ' || line[p-1] == '\t' {
			p--
		}
		return p
	}

	sc := scanner{line: line}
	// value scans one header value from pos. It returns where the pairs end
	// and where the value ends.
	value := func(pos int, end headerEnd, setCookie bool) (next, stop int) {
		if !setCookie {
			// A pair that does not parse (flag, a=b,c, data={...}) skips to
			// the next ';' so later cookies are still found.
			for {
				if p := pair(pos, end, false); p >= 0 {
					pos = p
				}
				i, s := sc.next(end, pos, sepSemicolon)
				if i < 0 {
					return pos, s
				}
				pos = i + 1
			}
		}

		// Set-Cookie attributes (Path, Expires, ...) follow the cookie after
		// ';'. A folded header joins more cookies with ", ", and a Go header
		// dump joins them with a space.
		if p := pair(pos, end, false); p >= 0 {
			pos = p
		}
		kind := sepComma
		if end.closer == ']' {
			kind = sepCommaOrSpace
		}
		for {
			i, s := sc.next(end, pos, kind)
			if i < 0 {
				return pos, s
			}
			pos = i + 1
			if line[i] != ',' && i > 0 && strings.IndexByte("; \t", line[i-1]) >= 0 {
				continue
			}
			// After a space in a Go header dump a new value starts, so an
			// attribute name there is a cookie name.
			if p := pair(pos, end, line[i] == ','); p >= 0 {
				pos = p
			}
		}
	}

	pos := 0
	for pos < len(line) {
		loc := cookieHeader.FindStringSubmatchIndex(line[pos:])
		if loc == nil {
			break
		}
		setCookie := loc[2] >= 0 || loc[4] >= 0
		open := line[pos+loc[6] : pos+loc[7]]
		end := newHeaderEnd(open)
		if end.closer == 0 {
			end = enclosingQuote(line, pos+loc[0])
		}
		array := strings.IndexByte(open, '[') >= 0 && end.closer != ']'
		pos += loc[1]

		next, stop := value(pos, end, setCookie)
		for array && stop < len(line) {
			var p int
			if p, end = nextElement(line, stop, end); p < 0 {
				break
			}
			next, stop = value(p, end, setCookie)
		}
		pos = next
	}
	return findings
}
