package format

import (
	"errors"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

// RedactionFailed is the text that replaces input that could not be redacted.
const RedactionFailed = "[wick: redaction failed]"

// ErrUnparsedSecret is returned when the input looks like it holds a
// Kubernetes Secret but is not valid JSON or YAML. Secret values are found
// by their position in the parsed object, so pattern detection alone cannot
// redact them.
var ErrUnparsedSecret = errors.New("input holds a Kubernetes Secret that could not be parsed")

// Process auto-detects the input format and applies the appropriate redaction strategy.
// When the input cannot be redacted (see ProcessStrict), it returns
// RedactionFailed and no findings.
func Process(input string, detector *detect.Detector, replacer redact.Replacer) (string, []detect.Finding) {
	out, findings, err := ProcessStrict(input, detector, replacer)
	if err != nil {
		return RedactionFailed, nil
	}
	return out, findings
}

// ProcessStrict is Process with an error for input that cannot be redacted.
// When the input has a Kubernetes Secret marker and no JSON or YAML parser
// accepts it, ProcessStrict returns RedactionFailed and ErrUnparsedSecret.
func ProcessStrict(input string, detector *detect.Detector, replacer redact.Replacer) (string, []detect.Finding, error) {
	f := Detect(input)
	switch f {
	case FormatJSON:
		if out, findings, ok := processJSON(input, detector, replacer, true); ok {
			return out, findings, nil
		}
	case FormatYAML:
		if out, findings, ok := processYAML(input, detector, replacer, false); ok {
			return out, findings, nil
		}
	}
	if hasSecretMarker(input) {
		// A Secret in YAML flow style on one line is classified as plain
		// text, but it still parses as YAML.
		if out, findings, ok := processYAML(input, detector, replacer, true); ok {
			return out, findings, nil
		}
		return RedactionFailed, nil, ErrUnparsedSecret
	}
	if f == FormatEnv {
		out, findings := ProcessEnv(input, detector, replacer)
		return out, findings, nil
	}
	out, findings := ProcessPlain(input, detector, replacer)
	return out, findings, nil
}
