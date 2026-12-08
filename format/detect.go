// Package format provides format-aware detection and redaction for JSON, YAML, .env, and plaintext.
package format

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Format represents a detected input format.
type Format int

// Supported input formats.
const (
	FormatPlain Format = iota
	FormatJSON
	FormatYAML
	FormatEnv
)

// Detect auto-detects the format of the input content.
func Detect(content string) Format {
	trimmed := strings.TrimSpace(content)
	if len(trimmed) == 0 {
		return FormatPlain
	}

	// JSON: starts with { or [ and is valid JSON
	if (trimmed[0] == '{' || trimmed[0] == '[') && (json.Valid([]byte(trimmed)) || isJSONStream(trimmed)) {
		return FormatJSON
	}

	// .env: all non-empty, non-comment lines match KEY=VALUE
	if looksLikeEnv(trimmed) {
		return FormatEnv
	}

	// YAML: contains "key: value" patterns
	if looksLikeYAML(trimmed) {
		return FormatYAML
	}

	return FormatPlain
}

// envKey matches a variable name. Text such as a URL with a query string
// also has the KEY=VALUE shape, but its "key" is not a name.
var envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// isJSONStream reports whether content is two or more JSON values one after
// another, such as the output of kubectl get -w -o json.
func isJSONStream(content string) bool {
	_, err := decodeJSONStream(content)
	return err == nil
}

// decodeJSONStream decodes every JSON value in input. It returns an error
// when input holds fewer than two values or anything that is not JSON.
func decodeJSONStream(input string) ([]any, error) {
	dec := json.NewDecoder(strings.NewReader(input))
	dec.UseNumber()
	var vals []any
	for {
		var v any
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		vals = append(vals, v)
	}
	if len(vals) < 2 {
		return nil, errors.New("not a JSON value stream")
	}
	return vals, nil
}

// secretMarker matches the kind field of a Kubernetes Secret or SecretList
// in JSON or YAML. YAML keys can be quoted and a line can end in a comment.
var secretMarker = regexp.MustCompile(`"kind"\s*:\s*"Secret(?:List)?"|(?m)^[\s-]*["']?kind["']?\s*:\s*["']?Secret(?:List)?["']?\s*(?:#.*)?$|[{,]\s*["']?kind["']?\s*:\s*["']?Secret(?:List)?["']?\s*[,}]`)

// hasSecretMarker reports whether s looks like it holds a Kubernetes Secret.
func hasSecretMarker(s string) bool {
	if strings.Contains(s, `\u00`) {
		// JSON can spell any letter of the marker as an escape.
		s = asciiEscape.ReplaceAllStringFunc(s, func(esc string) string {
			n, err := strconv.ParseUint(esc[2:], 16, 8)
			if err != nil {
				return esc
			}
			return string(rune(n))
		})
	}
	return secretMarker.MatchString(s)
}

var asciiEscape = regexp.MustCompile(`\\u00[0-7][0-9A-Fa-f]`)

func looksLikeEnv(content string) bool {
	lines := strings.Split(content, "\n")
	envLines := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.Contains(line, "=") {
			return false
		}
		parts := strings.SplitN(line, "=", 2)
		if !envKey.MatchString(strings.TrimSpace(parts[0])) {
			return false
		}
		envLines++
	}
	return envLines > 0
}

func looksLikeYAML(content string) bool {
	lines := strings.Split(content, "\n")
	yamlIndicators := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// A YAML document marker is exactly "---" (optionally followed by
		// content after a space); "-----BEGIN ... KEY-----" is PEM, not YAML.
		if trimmed == "---" || strings.HasPrefix(trimmed, "--- ") {
			yamlIndicators++
			continue
		}
		if strings.Contains(trimmed, ": ") || strings.HasSuffix(trimmed, ":") {
			yamlIndicators++
		}
		if strings.HasPrefix(trimmed, "- ") {
			yamlIndicators++
		}
	}
	return yamlIndicators >= 2
}
