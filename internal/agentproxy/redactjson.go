package agentproxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/redact"
)

// The errors of the response stage go to the agent in the 502 message. They
// hold fixed text only, never bytes from the upstream body.
var (
	errNotJSON  = errors.New("the body could not be read as one JSON object")
	errRedact   = errors.New("the body could not be redacted")
	errBadEvent = errors.New("a watch event does not have the form of a Kubernetes watch event")
	errListForm = errors.New("the items of a list or the rows of a Table are not an array")
)

const lastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

// decodeStrict reads exactly one JSON value from r. Anything other than
// white space after the value is an error. A limit error from r is returned
// as it is. Every other error becomes errNotJSON, because the text of a
// decoder error can quote the body.
func decodeStrict(r io.Reader) (any, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, decodeError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, decodeError(err)
	}
	return v, nil
}

func decodeError(err error) error {
	for _, limit := range []error{errBodyTooLarge, errInFlightBytes, errEventTooLarge} {
		if errors.Is(err, limit) {
			return limit
		}
	}
	return errNotJSON
}

// encodeJSON returns v as one line of JSON that ends with a line feed.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, errRedact
	}
	return buf.Bytes(), nil
}

// redactor applies the structural rules and the session detector to decoded
// JSON values.
type redactor struct {
	detector *detect.Detector
	replacer redact.Replacer
	// keys holds the detector result for each object key of one response.
	// A list repeats the same keys in every item.
	keys map[string]string
	// keyBytes is the size of the keys and results in keys.
	keyBytes int
	// tableNames holds the name columns of the last Table that had column
	// definitions. In a Table watch, the API server sends the column
	// definitions in the first event only.
	tableNames []int
}

// forResponse returns a redactor with its own key cache. One response, or
// one watch stream, uses it from one goroutine.
func (r redactor) forResponse() *redactor {
	r.keys = make(map[string]string)
	r.keyBytes = 0
	return &r
}

// text removes sensitive values from plain text.
func (r *redactor) text(s string) string {
	out, _ := format.ProcessPlain(s, r.detector, r.replacer)
	return out
}

// The key cache lives as long as a watch stream, so it has a byte limit as
// well as an entry limit.
const (
	maxCachedKeys     = 4096
	maxCachedKeyBytes = 1 << 20
)

// redactKeys runs every object key under v through the detector.
// format.ProcessJSON checks values only, and a key can hold a value: the
// managedFields of a pod have keys such as k:{"ip":"10.0.0.1"}. Two keys
// that become the same text stay two keys.
func (r *redactor) redactKeys(v any) {
	switch val := v.(type) {
	case []any:
		for _, child := range val {
			r.redactKeys(child)
		}
	case map[string]any:
		var changed []string
		for key, child := range val {
			r.redactKeys(child)
			if r.key(key) != key {
				changed = append(changed, key)
			}
		}
		sort.Strings(changed)
		// next holds the next suffix to try for each redacted name, so that
		// many keys with one redacted name do not search from 2 each time.
		var next map[string]int
		for _, key := range changed {
			child := val[key]
			delete(val, key)
			base := r.key(key)
			name := base
			if _, taken := val[name]; taken {
				if next == nil {
					next = make(map[string]int)
				}
				n := max(next[base], 2)
				for {
					name = base + " (" + strconv.Itoa(n) + ")"
					n++
					if _, taken := val[name]; !taken {
						break
					}
				}
				next[base] = n
			}
			val[name] = child
		}
	}
}

func (r *redactor) key(key string) string {
	if out, ok := r.keys[key]; ok {
		return out
	}
	out, _ := format.ProcessPlain(key, r.detector, r.replacer)
	if r.keys == nil {
		return out
	}
	if len(r.keys) >= maxCachedKeys {
		clear(r.keys)
		r.keyBytes = 0
	}
	if size := len(key) + len(out); r.keyBytes+size <= maxCachedKeyBytes {
		r.keys[key] = out
		r.keyBytes += size
	}
	return out
}

// restore is a value that the detector must not see or change. The protect
// step takes it out of the tree, and the restore step puts value at path in
// the output of the detector.
type restore struct {
	path  []any
	value any
}

type protector struct {
	red      *redactor
	restores []restore
}

func join(path []any, more ...any) []any {
	out := make([]any, 0, len(path)+len(more))
	return append(append(out, path...), more...)
}

// keep makes the string at m[key] skip the detector.
func (p *protector) keep(m map[string]any, key string, path []any) {
	s, ok := m[key].(string)
	if !ok || s == "" {
		return
	}
	p.restores = append(p.restores, restore{path: join(path, key), value: s})
	m[key] = ""
}

// unit runs one value through the detector. protect first takes the identity
// fields and the Secret values out of the value. The detector output has the
// same shape as its input, so each restore finds its path again. A path that
// is missing in the output is an error.
func (r *redactor) unit(v any, protect func(*protector)) (any, error) {
	p := &protector{red: r}
	if protect != nil {
		protect(p)
	}
	in, err := json.Marshal(v)
	if err != nil {
		return nil, errRedact
	}
	text, _ := format.ProcessJSON(string(in), r.detector, r.replacer)
	out, err := decodeStrict(strings.NewReader(text))
	if err != nil {
		return nil, errRedact
	}
	for _, rs := range p.restores {
		if !setPath(out, rs.path, rs.value) {
			return nil, errRedact
		}
	}
	r.redactKeys(out)
	return out, nil
}

func setPath(root any, path []any, value any) bool {
	cur := root
	for i, step := range path {
		last := i == len(path)-1
		switch key := step.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return false
			}
			next, ok := m[key]
			if !ok {
				return false
			}
			if last {
				m[key] = value
			}
			cur = next
		case int:
			a, ok := cur.([]any)
			if !ok || key >= len(a) {
				return false
			}
			if last {
				a[key] = value
			}
			cur = a[key]
		default:
			return false
		}
	}
	return len(path) > 0
}

var identityMetadata = []string{"name", "namespace", "uid", "resourceVersion", "generation", "continue"}

// The API server checks only that the fields of an owner reference are not
// empty, so a user who can write an object can put any text there. A field
// skips the detector only when it has the shape of the identity it names.
// kind is not in the list: an AWS access key ID has the shape of a kind, and
// the detector does not change real kinds.
var identityOwnerRef = map[string]*regexp.Regexp{
	"apiVersion": regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?v[0-9]+((alpha|beta)[0-9]+)?$`),
	"name":       regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`),
	"uid":        regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`),
}

// object applies the rules for one API object at path. secret is true when
// the URL path or the list kind already says that the object is a Secret.
func (p *protector) object(v any, path []any, secret bool) {
	obj, ok := v.(map[string]any)
	if !ok {
		return
	}
	if kind, _ := obj["kind"].(string); kind == "Secret" {
		secret = true
	}
	if secret {
		p.maskSecret(obj, path)
	} else if isHelmRelease(obj) {
		p.maskHelmRelease(obj, path)
	}
	if kind, _ := obj["kind"].(string); secret || kind == "SecretList" {
		p.maskItems(obj, path)
	}
	p.nestedSecrets(obj, join(path))
	p.keep(obj, "kind", path)
	p.keep(obj, "apiVersion", path)
	md, ok := obj["metadata"].(map[string]any)
	if !ok {
		return
	}
	mdPath := join(path, "metadata")
	for _, key := range identityMetadata {
		p.keep(md, key, mdPath)
	}
	refs, _ := md["ownerReferences"].([]any)
	for i, ref := range refs {
		if m, ok := ref.(map[string]any); ok {
			for key, shape := range identityOwnerRef {
				if s, _ := m[key].(string); shape.MatchString(s) {
					p.keep(m, key, join(mdPath, "ownerReferences", i))
				}
			}
		}
	}
}

// nestedSecrets applies the Secret rule to every Secret and SecretList at any
// depth under v, such as a SecretList in the status of a custom resource. It
// also masks every Helm release object at any depth.
// format.ProcessJSON knows only objects with kind Secret, and the items of a
// SecretList have no kind. path is the path of v. The function appends to it
// and restores it, and the mask functions copy it.
func (p *protector) nestedSecrets(v any, path []any) {
	visit := func(child any, step any) {
		switch c := child.(type) {
		case map[string]any:
			path = append(path, step)
			switch kind, _ := c["kind"].(string); kind {
			case "Secret":
				p.maskSecret(c, path)
			case "SecretList":
				p.maskItems(c, path)
			default:
				if isHelmRelease(c) {
					p.maskHelmRelease(c, path)
				}
			}
			p.nestedSecrets(c, path)
			path = path[:len(path)-1]
		case []any:
			path = append(path, step)
			p.nestedSecrets(c, path)
			path = path[:len(path)-1]
		}
	}
	switch val := v.(type) {
	case map[string]any:
		for key, child := range val {
			visit(child, key)
		}
	case []any:
		for i, child := range val {
			visit(child, i)
		}
	}
}

// maskSecret replaces every value under data and stringData. It does not ask
// the detector whether a value is a secret: the position decides. A payload
// that does not have the form of a Secret is replaced as a whole.
func (p *protector) maskSecret(obj map[string]any, path []any) {
	for _, field := range []string{"data", "stringData"} {
		encode := field == "data"
		switch payload := obj[field].(type) {
		case nil:
		case map[string]any:
			for key, value := range payload {
				if value == nil || value == "" {
					continue
				}
				var masked string
				if encode {
					masked = p.red.maskData(value)
				} else {
					masked = p.red.mask(value, false)
				}
				p.restores = append(p.restores, restore{path: join(path, field, key), value: masked})
				payload[key] = ""
			}
		default:
			p.restores = append(p.restores, restore{path: join(path, field), value: p.red.mask(payload, encode)})
			obj[field] = ""
		}
	}
	md, _ := obj["metadata"].(map[string]any)
	annotations, _ := md["annotations"].(map[string]any)
	if s, ok := annotations[lastAppliedAnnotation].(string); ok && s != "" {
		annotations[lastAppliedAnnotation] = p.red.maskLastApplied(s)
	}
}

// isHelmRelease reports whether obj is Helm release storage. Helm 3 labels
// its releases owner=helm and names them sh.helm.release.v1.*. Helm 2 used the
// label OWNER=TILLER. With the ConfigMap driver the release is a gzip and
// base64 payload, so the detector cannot see the values in it.
func isHelmRelease(obj map[string]any) bool {
	md, _ := obj["metadata"].(map[string]any)
	if name, _ := md["name"].(string); strings.HasPrefix(name, helmReleasePrefix) {
		return true
	}
	labels, _ := md["labels"].(map[string]any)
	owner, _ := labels["owner"].(string)
	tiller, _ := labels["OWNER"].(string)
	return owner == "helm" || tiller == "TILLER"
}

// maskHelmRelease replaces every value under data and binaryData of a Helm
// release object. binaryData keeps the base64 form of the placeholder.
func (p *protector) maskHelmRelease(obj map[string]any, path []any) {
	for _, field := range []string{"data", "binaryData"} {
		switch payload := obj[field].(type) {
		case nil:
		case map[string]any:
			for key, value := range payload {
				if value == nil || value == "" {
					continue
				}
				var masked string
				if field == "binaryData" {
					masked = p.red.maskData(value)
				} else {
					masked = p.red.mask(value, false)
				}
				p.restores = append(p.restores, restore{path: join(path, field, key), value: masked})
				payload[key] = ""
			}
		default:
			p.restores = append(p.restores, restore{path: join(path, field), value: p.red.mask(payload, field == "binaryData")})
			obj[field] = ""
		}
	}
}

// maskItems applies the Secret rule to everything under the items field of
// obj, at every depth. The items of a list response do not come here: body
// handles them one at a time. This covers a list inside another value, such
// as a list in a list item or in a watch event. An items field that is not an
// array is replaced as a whole.
func (p *protector) maskItems(obj map[string]any, path []any) {
	switch items := obj["items"].(type) {
	case nil:
	case []any:
		for i, item := range items {
			if m, ok := item.(map[string]any); ok {
				itemPath := join(path, "items", i)
				p.maskSecret(m, itemPath)
				p.maskItems(m, itemPath)
			}
		}
	default:
		p.restores = append(p.restores, restore{path: join(path, "items"), value: p.red.mask(items, false)})
		obj["items"] = ""
	}
}

// mask returns the placeholder for one Secret value. With encode set, the
// result is the base64 form of the placeholder, so that a typed client can
// still decode the data field.
func (r *redactor) mask(v any, encode bool) string {
	s, ok := v.(string)
	if !ok {
		b, _ := json.Marshal(v)
		s = string(b)
	}
	out := r.replacer.Replace(s, detect.Finding{
		Category: "secret",
		RuleID:   detect.KubernetesSecretRuleID,
		Value:    s,
		End:      len(s),
		Line:     1,
	})
	if encode {
		return base64.StdEncoding.EncodeToString([]byte(out))
	}
	return out
}

// maskData returns the base64 placeholder for one value of the data field
// of a Secret. The token belongs to the decoded form, so a value gets one
// token in data, in stringData and in the last-applied annotation.
func (r *redactor) maskData(v any) string {
	return r.mask(decodeData(v), true)
}

// decodeData returns the decoded form of a base64 Secret data value. A value
// that is not base64 of UTF-8 text stays as it is.
func decodeData(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) {
		return v
	}
	return string(raw)
}

// maskLastApplied replaces the Secret values in the last-applied annotation
// of a Secret. An annotation that is not a JSON object is replaced as a whole.
func (r *redactor) maskLastApplied(annotation string) string {
	v, err := decodeStrict(strings.NewReader(annotation))
	obj, ok := v.(map[string]any)
	if err != nil || !ok {
		return r.mask(annotation, false)
	}
	for _, field := range []string{"data", "stringData"} {
		switch payload := obj[field].(type) {
		case nil:
		case map[string]any:
			for key, value := range payload {
				if value == nil || value == "" {
					continue
				}
				if field == "data" {
					value = decodeData(value)
				}
				payload[key] = r.mask(value, false)
			}
		default:
			obj[field] = r.mask(payload, false)
		}
	}
	out, err := encodeJSON(obj)
	if err != nil {
		return r.mask(annotation, false)
	}
	return strings.TrimSuffix(string(out), "\n")
}

func isTable(obj map[string]any) bool {
	kind, _ := obj["kind"].(string)
	apiVersion, _ := obj["apiVersion"].(string)
	return kind == "Table" && strings.HasPrefix(apiVersion, "meta.k8s.io/")
}

// nameColumns returns the indexes of the Table columns with the name "name".
func nameColumns(table map[string]any) []int {
	var out []int
	columns, _ := table["columnDefinitions"].([]any)
	for i, c := range columns {
		column, _ := c.(map[string]any)
		if name, _ := column["name"].(string); strings.EqualFold(name, "name") {
			out = append(out, i)
		}
	}
	return out
}

// row applies the rules for one Table row. A cell in a name column skips the
// detector only when it equals the name of the row object. A custom resource
// can define a column with the name "name" that prints any other field, and
// such a cell must go through the detector.
func (p *protector) row(v any, names []int, secret bool) {
	row, ok := v.(map[string]any)
	if !ok {
		return
	}
	object, _ := row["object"].(map[string]any)
	md, _ := object["metadata"].(map[string]any)
	name, _ := md["name"].(string)
	p.object(row["object"], []any{"object"}, secret)
	cells, _ := row["cells"].([]any)
	for _, i := range names {
		if i < len(cells) && name != "" && cells[i] == name {
			p.restores = append(p.restores, restore{path: []any{"cells", i}, value: name})
			cells[i] = ""
		}
	}
}

// decodeRawObject reads exactly one JSON object from r and returns its
// fields without decoding them. The decoder checks the syntax of the whole
// object.
func decodeRawObject(r io.Reader) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(r)
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, decodeError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, decodeError(err)
	}
	if raw == nil {
		return nil, errNotJSON
	}
	return raw, nil
}

// body redacts the body of one response or the object of one watch event,
// and returns the new encoding. The items of a list and the rows of a Table
// stay in raw form until their turn, and each one is decoded, redacted and
// encoded alone. The proxy then never holds the decoded form of a whole
// list, which is many times the size of the body. collection is true when
// the request can return a list.
func (r *redactor) body(raw map[string]json.RawMessage, secret, collection bool) ([]byte, error) {
	rawString := func(key string) string {
		var s string
		_ = json.Unmarshal(raw[key], &s)
		return s
	}
	kind := rawString("kind")
	field := ""
	switch {
	case isTable(map[string]any{"kind": kind, "apiVersion": rawString("apiVersion")}):
		field = "rows"
	case collection:
		field = "items"
		if kind == "SecretList" {
			secret = true
		}
	}
	var parts []json.RawMessage
	if rawParts, ok := raw[field]; field == "" || !ok || bytes.Equal(bytes.TrimSpace(rawParts), []byte("null")) {
		field = ""
	} else if json.Unmarshal(rawParts, &parts) != nil {
		// The rules for list items and Table rows cannot apply to a value
		// that is not an array, so the body does not pass.
		return nil, errListForm
	} else {
		delete(raw, field)
	}

	obj := make(map[string]any, len(raw))
	for key, value := range raw {
		v, err := decodeStrict(bytes.NewReader(value))
		if err != nil {
			return nil, errRedact
		}
		obj[key] = v
		delete(raw, key)
	}
	names := nameColumns(obj)
	if columns, _ := obj["columnDefinitions"].([]any); len(columns) > 0 && isTable(obj) {
		r.tableNames = names
	} else if field == "rows" {
		names = r.tableNames
	}
	out, err := r.unit(obj, func(p *protector) { p.object(obj, nil, secret) })
	if err != nil {
		return nil, err
	}
	if field == "" {
		return encodeJSON(out)
	}
	envelope, ok := out.(map[string]any)
	if !ok {
		return nil, errRedact
	}
	for i, rawPart := range parts {
		part, err := decodeStrict(bytes.NewReader(rawPart))
		if err != nil {
			return nil, errRedact
		}
		protect := func(p *protector) { p.object(part, nil, secret) }
		if field == "rows" {
			protect = func(p *protector) { p.row(part, names, secret) }
		}
		if part, err = r.unit(part, protect); err != nil {
			return nil, err
		}
		if parts[i], err = encodeJSON(part); err != nil {
			return nil, err
		}
	}
	envelope[field] = parts
	return encodeJSON(envelope)
}

var watchEventTypes = map[string]bool{"ADDED": true, "MODIFIED": true, "DELETED": true, "BOOKMARK": true, "ERROR": true}

// event redacts one watch event and returns it as one line. The output
// holds only the type and the object.
func (r *redactor) event(ev map[string]json.RawMessage, secret bool) ([]byte, error) {
	var eventType string
	if json.Unmarshal(ev["type"], &eventType) != nil || !watchEventTypes[eventType] {
		return nil, errBadEvent
	}
	object, err := decodeRawObject(bytes.NewReader(ev["object"]))
	if err != nil {
		return nil, errBadEvent
	}
	out, err := r.body(object, secret, false)
	if err != nil {
		return nil, err
	}
	return encodeJSON(map[string]any{"type": eventType, "object": json.RawMessage(out)})
}

// openAPIIndexURL matches the links in the /openapi/v3 index. The hash is the
// SHA-512 of the linked document, as 128 upper-case hex digits.
var openAPIIndexURL = regexp.MustCompile(`^/openapi/v3/[A-Za-z0-9._/-]+\?hash=[0-9A-F]{128}$`)

// openAPIIndex redacts the /openapi/v3 index. The links skip the detector,
// because a rule that changes a hash breaks the request for the document.
func (r *redactor) openAPIIndex(v any) (any, error) {
	return r.unit(v, func(p *protector) {
		index, _ := v.(map[string]any)
		paths, _ := index["paths"].(map[string]any)
		for name, entry := range paths {
			m, _ := entry.(map[string]any)
			if link, _ := m["serverRelativeURL"].(string); openAPIIndexURL.MatchString(link) {
				p.keep(m, "serverRelativeURL", []any{"paths", name})
			}
		}
	})
}
