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

func (s *scanner) next(e headerEnd, pos, kind int) int {
	k := scanKey{e, kind}
	if r, ok := s.last[k]; ok && pos >= r.start && pos <= r.stop && (r.sep < 0 || pos <= r.sep) {
		return r.sep
	}
	sep, stop := e.next(s.line, pos, kind)
	if s.last == nil {
		s.last = make(map[scanKey]scanResult)
	}
	s.last[k] = scanResult{start: pos, sep: sep, stop: stop}
	return sep
}

// matchCookies returns a finding for each cookie value in the Cookie and
// Set-Cookie headers on line.
func (d *Detector) matchCookies(line string, lineNum int) []Finding {
	if d.disabled[CookieRuleID] {
		return nil
	}
	var findings []Finding
	// pair parses a cookie at pos. It returns the end of the pair, or -1 when
	// no pair parses there or the name is a Set-Cookie attribute.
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
		return pos + m[1]
	}

	sc := scanner{line: line}
	pos := 0
	for pos < len(line) {
		loc := cookieHeader.FindStringSubmatchIndex(line[pos:])
		if loc == nil {
			break
		}
		setCookie := loc[2] >= 0 || loc[4] >= 0
		end := newHeaderEnd(line[pos+loc[6] : pos+loc[7]])
		pos += loc[1]

		if !setCookie {
			// A pair that does not parse (flag, a=b,c, data={...}) skips to
			// the next ';' so later cookies are still found.
			for {
				if p := pair(pos, end, false); p >= 0 {
					pos = p
				}
				i := sc.next(end, pos, sepSemicolon)
				if i < 0 {
					break
				}
				pos = i + 1
			}
			continue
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
			i := sc.next(end, pos, kind)
			if i < 0 {
				break
			}
			pos = i + 1
			if line[i] != ',' && i > 0 && strings.IndexByte("; \t", line[i-1]) >= 0 {
				continue
			}
			if p := pair(pos, end, true); p >= 0 {
				pos = p
			}
		}
	}
	return findings
}
