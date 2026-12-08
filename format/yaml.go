package format

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
	"gopkg.in/yaml.v3"
)

// ProcessYAML parses YAML, redacts string values, and preserves structure/comments.
func ProcessYAML(input string, detector *detect.Detector, replacer redact.Replacer) (string, []detect.Finding) {
	out, findings, ok := processYAML(input, detector, replacer, false)
	if !ok {
		return ProcessPlain(input, detector, replacer)
	}
	return out, findings
}

// processYAML is ProcessYAML without the plain-text fallback. ok is false
// when input is not YAML, or when requireSecret is set and input holds no
// Kubernetes Secret.
func processYAML(input string, detector *detect.Detector, replacer redact.Replacer, requireSecret bool) (string, []detect.Finding, bool) {
	docs, err := decodeYAMLStream(input)
	if err != nil {
		return "", nil, false
	}
	if requireSecret && !slices.ContainsFunc(docs, hasSecret) {
		return "", nil, false
	}

	var allFindings []detect.Finding
	for _, doc := range docs {
		walkYAML(doc, "", detector, replacer, &allFindings)
	}

	out, err := encodeYAMLStream(docs)
	if err != nil {
		return "", nil, false
	}
	return out, allFindings, true
}

// decodeYAMLStream decodes every document in input; yaml.Unmarshal would
// keep only the first. Input with an unquoted mapping key containing
// whitespace is rejected: that is how log lines with ": " parse, and
// re-encoding them would rewrite the text (long keys become "? key"). A
// stream with a Kubernetes Secret in it is kept as YAML regardless, since
// its values are only recognized structurally.
func decodeYAMLStream(input string) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(strings.NewReader(input))
	var docs []*yaml.Node
	prose, secret := false, false
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		prose = prose || hasProseKey(&doc)
		secret = secret || hasSecret(&doc)
		docs = append(docs, &doc)
	}
	if len(docs) == 0 {
		return nil, errors.New("no YAML documents")
	}
	if prose && !secret {
		return nil, errors.New("mapping key contains whitespace; not treating input as YAML")
	}
	return docs, nil
}

func hasProseKey(n *yaml.Node) bool {
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind == yaml.ScalarNode && k.Style == 0 && strings.ContainsAny(k.Value, " \t") {
				return true
			}
		}
	}
	for _, c := range n.Content {
		if hasProseKey(c) {
			return true
		}
	}
	return false
}

func hasSecret(n *yaml.Node) bool {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if v := resolveAlias(n.Content[i+1]).Value; n.Content[i].Value == "kind" && (v == "Secret" || v == "SecretList") {
				return true
			}
		}
	}
	for _, c := range n.Content {
		if hasSecret(c) {
			return true
		}
	}
	return false
}

func encodeYAMLStream(docs []*yaml.Node) (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			return "", err
		}
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// walkYAML redacts node. inherited is the kind of a mapping that does not
// name its own, such as an item of a SecretList.
func walkYAML(node *yaml.Node, inherited string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) {
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			walkYAML(child, "", d, replacer, findings)
		}
	case yaml.MappingNode:
		name, isPair := pairName(func(k string) (string, bool) {
			for i := 0; i+1 < len(node.Content); i += 2 {
				if node.Content[i].Value == k && isStringScalar(node.Content[i+1]) {
					return node.Content[i+1].Value, true
				}
			}
			return "", false
		})
		kind, hasKind := "", false
		for i := 0; i+1 < len(node.Content); i += 2 {
			if v := resolveAlias(node.Content[i+1]); node.Content[i].Value == "kind" && isStringScalar(v) {
				kind, hasKind = v.Value, true
			}
		}
		if !hasKind {
			kind = inherited
		}
		// Content alternates: key, value, key, value...
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode := node.Content[i]
			valNode := node.Content[i+1]
			key := keyNode.Value
			if payload := resolveAlias(valNode); payload.Kind == yaml.MappingNode && isSecretPayload(kind, key) {
				redactSecretPayloadYAML(payload, d, replacer, findings)
				continue
			}
			// A key can hold a secret too, e.g. a token used as a map key.
			if isTextScalar(keyNode) {
				if result, changed := redactString(keyNode.Value, d, replacer, findings); changed {
					keyNode.Value = result
				}
			}
			// For scalar string values, pass the key as detection context so
			// keyword-anchored rules match.
			if isTextScalar(valNode) {
				if key == lastAppliedAnnotation {
					if result, changed := redactLastApplied(valNode.Value, d, replacer, findings); changed {
						valNode.Value = result
					}
				}
				redactFn := redactKeyedString
				ctxKey := key
				if isPair && isPairValueKey(key) {
					redactFn, ctxKey = redactPairValue, name
				}
				if result, changed := redactFn(ctxKey, valNode.Value, d, replacer, findings); changed {
					valNode.Value = result
				}
				continue
			}
			if valNode.Kind == yaml.SequenceNode {
				walkYAMLSeq(key, valNode, itemKind(kind, key), d, replacer, findings)
				continue
			}
			walkYAML(valNode, "", d, replacer, findings)
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			walkYAML(child, "", d, replacer, findings)
		}
	case yaml.ScalarNode:
		if isTextScalar(node) {
			if result, changed := redactString(node.Value, d, replacer, findings); changed {
				node.Value = result
			}
		}
	}
}

// walkYAMLSeq redacts a sequence that is the value of key. Its text scalars
// get key as detection context, the same as a scalar value of key. Mappings
// in it get kind as their inherited kind.
func walkYAMLSeq(key string, seq *yaml.Node, kind string, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) {
	for _, child := range seq.Content {
		switch {
		case isTextScalar(child):
			if result, changed := redactKeyedString(key, child.Value, d, replacer, findings); changed {
				child.Value = result
			}
		case child.Kind == yaml.SequenceNode:
			walkYAMLSeq(key, child, "", d, replacer, findings)
		default:
			walkYAML(child, kind, d, replacer, findings)
		}
	}
}

func redactSecretPayloadYAML(payload *yaml.Node, d *detect.Detector, replacer redact.Replacer, findings *[]detect.Finding) {
	for i := 0; i+1 < len(payload.Content); i += 2 {
		valNode := resolveAlias(payload.Content[i+1])
		if valNode.Kind != yaml.ScalarNode {
			walkYAML(valNode, "", d, replacer, findings)
			continue
		}
		// Unquoted stringData values such as PIN: 1234 are ints to YAML but
		// still secrets.
		if result, changed := redactSecretPayloadValue(valNode.Value, d, replacer, findings); changed {
			valNode.Value, valNode.Tag = result, "!!str"
		}
	}
}

// resolveAlias returns the node an alias refers to. A Secret value given as
// an alias is redacted at its anchor, so the value appears nowhere in the
// output, including under the anchor's own key.
func resolveAlias(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

func isStringScalar(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && (n.Tag == "!!str" || n.Tag == "")
}

// isTextScalar reports whether n is a scalar whose value can hold text. A
// scalar with a local tag, such as !Sub or !Ref in a CloudFormation template,
// is text; only the core types that are not strings are excluded.
func isTextScalar(n *yaml.Node) bool {
	if n.Kind != yaml.ScalarNode {
		return false
	}
	switch n.Tag {
	case "!!int", "!!float", "!!bool", "!!null", "!!timestamp":
		return false
	}
	return true
}
