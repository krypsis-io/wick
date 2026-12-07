package format

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

// lastAppliedAnnotation holds the full object as JSON for anything created
// with kubectl apply, including a Secret's data.
const lastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

// isSecretPayload reports whether key, in an object of the given kind, holds
// the values of a Kubernetes Secret.
func isSecretPayload(kind, key string) bool {
	return kind == "Secret" && (key == "data" || key == "stringData")
}

// redactSecretPayloadValue redacts val in full as a Kubernetes Secret value.
func redactSecretPayloadValue(val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	f, ok := d.KubernetesSecretValue(val)
	if !ok {
		return val, false
	}
	*findings = append(*findings, f)
	return replacer.Replace(val, f), true
}

// redactLastApplied redacts the Secret values inside a
// last-applied-configuration annotation. The annotation is decoded, each
// string under data and stringData is replaced, and the object is encoded
// again, so a value is redacted however the annotation spells it. An
// annotation with nothing to redact keeps its exact bytes.
//
// The finding and the replacer get the value as JSON string content, not the
// decoded value. A token then stands for text at the annotation's escaping
// level, the same as every other token in the string, and rehydration can
// substitute the original into the annotation without breaking its JSON.
func redactLastApplied(val string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(val))
	dec.UseNumber()
	var obj map[string]any
	if dec.Decode(&obj) != nil || obj == nil {
		return val, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return val, false
	}
	if kind, _ := obj["kind"].(string); kind != "Secret" {
		return val, false
	}

	var found []detect.Finding
	for _, field := range []string{"data", "stringData"} {
		payload, ok := obj[field].(map[string]any)
		if !ok {
			continue
		}
		keys := make([]string, 0, len(payload))
		for k := range payload {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s, ok := payload[k].(string)
			if !ok {
				continue
			}
			enc := jsonStringContent(s)
			f, ok := d.KubernetesSecretValue(enc)
			if !ok {
				continue
			}
			found = append(found, f)
			payload[k] = replacer.Replace(enc, f)
		}
	}
	if len(found) == 0 {
		return val, false
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// The replacement must appear as the replacer wrote it, or rehydration
	// does not find the token.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return val, false
	}
	*findings = append(*findings, found...)

	const jsonSpace = " \t\r\n"
	body := strings.TrimLeft(val, jsonSpace)
	lead := val[:len(val)-len(body)]
	trail := body[len(strings.TrimRight(body, jsonSpace)):]
	return lead + strings.TrimSuffix(buf.String(), "\n") + trail, true
}

// itemKind returns the kind that the items under key inherit in an object of
// the given kind. The items of a SecretList are Secrets, and the API server
// omits their kind.
func itemKind(kind, key string) string {
	if kind == "SecretList" && key == "items" {
		return "Secret"
	}
	return ""
}
