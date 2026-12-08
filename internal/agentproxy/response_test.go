package agentproxy

import (
	"bufio"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const (
	// The detector reports these values outside the identity fields.
	phoneShaped = "4155550123"
	ipShaped    = "10.0.12.34"
)

// proxyDetector returns a detector with the IP address rules set the way the
// proxy configuration sets them.
func proxyDetector(t testing.TB, redactIPs bool) *detect.Detector {
	t.Helper()
	d, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	if !redactIPs {
		d.DisableRules([]string{"ipv4", "ipv6"})
	}
	return d
}

func testResponder(t testing.TB, redactIPs bool, change func(*limits)) *Responder {
	t.Helper()
	l := defaultLimits()
	if change != nil {
		change(&l)
	}
	r, err := newResponder(ResponseOptions{Detector: proxyDetector(t, redactIPs), Replacer: redact.Redacted}, l)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func responderSession(t *testing.T, r *Responder, handler http.Handler) *Session {
	t.Helper()
	return startSession(t, Config{
		Upstream: startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)}),
		Response: r.Handle,
		Redact:   r.Redact,
	})
}

// serve returns an upstream handler that sends body with the content type.
// An empty content type sends no Content-Type header.
func serve(contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if contentType == "" {
			w.Header()["Content-Type"] = nil
		} else {
			w.Header().Set("Content-Type", contentType)
		}
		_, _ = io.WriteString(w, body)
	}
}

func serveJSON(body string) http.HandlerFunc { return serve("application/json", body) }

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func toJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func decodeBody(t *testing.T, body string) map[string]any {
	t.Helper()
	v, err := decodeStrict(strings.NewReader(body))
	if err != nil {
		t.Fatalf("the body is not one JSON value: %s", body)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("the body is not a JSON object: %s", body)
	}
	return m
}

// at returns the value at a path of object keys and array indexes.
func at(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, step := range path {
		switch key := step.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("no object at %v in path %v", key, path)
			}
			v = m[key]
		case int:
			a, ok := v.([]any)
			if !ok || key >= len(a) {
				t.Fatalf("no array element at %v in path %v", key, path)
			}
			v = a[key]
		}
	}
	return v
}

func wantOK(t *testing.T, got result) {
	t.Helper()
	if got.code != http.StatusOK {
		t.Fatalf("status code = %d, want 200; body: %s", got.code, got.body)
	}
}

func TestDefaultLimitsMatchDesign(t *testing.T) {
	want := limits{
		body: 64 << 20, event: 8 << 20, inFlight: 128 << 20, regular: 32, streams: 64,
		redactBase: 10 * time.Second, redactPerMiB: 5 * time.Second, abandoned: 4,
	}
	if got := defaultLimits(); got != want {
		t.Errorf("default limits = %+v, want %+v", got, want)
	}
}

func TestNewResponderNeedsItsParts(t *testing.T) {
	if _, err := NewResponder(ResponseOptions{Replacer: redact.Redacted}); err == nil {
		t.Error("a responder without a detector was accepted")
	}
	if _, err := NewResponder(ResponseOptions{Detector: proxyDetector(t, false)}); err == nil {
		t.Error("a responder without a replacer was accepted")
	}
}

func TestResponseRejectsBadJSON(t *testing.T) {
	marker := randomToken(t)
	bodies := map[string]string{
		"truncated object":  `{"kind":"PodList","note":"` + marker + `"`,
		"second value":      `{"note":"` + marker + `"}{"note":"` + marker + `"}`,
		"trailing text":     `{"kind":"PodList"} ` + marker,
		"protobuf":          "k8s\x00\n\x0c\n\x02v1\x12\x06Secret" + marker,
		"plain text":        "log line " + marker,
		"empty body":        "",
		"top-level array":   `["` + marker + `"]`,
		"top-level string":  `"` + marker + `"`,
		"top-level literal": `null`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			s := responderSession(t, testResponder(t, false, nil), serveJSON(body))
			for _, path := range []string{"/api/v1/pods", "/api/v1/namespaces/default/pods/a", "/openapi/v3/apis/apps/v1", "/openapi/v3", "/version"} {
				got := do(t, s, "GET", path)
				wantStatus(t, got, http.StatusBadGateway)
				wantAbsent(t, got, marker)
			}
		})
	}
}

func TestResponseContentType(t *testing.T) {
	marker := randomToken(t)
	body := `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[],"note":"` + marker + `"}`
	rejected := []string{
		"text/plain",
		"text/html",
		"application/vnd.kubernetes.protobuf",
		"application/yaml",
		"application/json-seq",
		"application/jsonx",
		"application/json; charset=latin1",
		"application/json; as=Table; as=Other",
		"",
	}
	for _, contentType := range rejected {
		t.Run("rejects "+contentType, func(t *testing.T) {
			s := responderSession(t, testResponder(t, false, nil), serve(contentType, body))
			paths := []string{"/api/v1/pods", "/api/v1/pods?watch=1", "/version"}
			if contentType != "text/plain" {
				paths = append(paths, podLogPath)
			}
			for _, path := range paths {
				got := do(t, s, "GET", path)
				wantStatus(t, got, http.StatusBadGateway)
				wantAbsent(t, got, marker)
			}
		})
	}

	t.Run("rejects a content encoding", func(t *testing.T) {
		handler := func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "br")
			serveJSON(body)(w, nil)
		}
		s := responderSession(t, testResponder(t, false, nil), http.HandlerFunc(handler))
		got := do(t, s, "GET", "/api/v1/pods")
		wantStatus(t, got, http.StatusBadGateway)
		wantAbsent(t, got, marker)
	})

	accepted := map[string]map[string]string{
		"application/json":                {},
		"application/json; charset=utf-8": {"charset": "utf-8"},
		"application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList": {"g": "apidiscovery.k8s.io", "v": "v2", "as": "APIGroupDiscoveryList"},
		`application/json;stream=watch;x-other="a b"`:                          {"stream": "watch"},
	}
	for contentType, wantParams := range accepted {
		t.Run("accepts "+contentType, func(t *testing.T) {
			s := responderSession(t, testResponder(t, false, nil), serve(contentType, body))
			got := do(t, s, "GET", "/apis")
			wantOK(t, got)
			mediaType, params, err := mime.ParseMediaType(got.header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" || !reflect.DeepEqual(params, wantParams) {
				t.Errorf("Content-Type = %q, want application/json with %v", got.header.Get("Content-Type"), wantParams)
			}
			if !strings.Contains(got.body, marker) {
				t.Errorf("the body lost a value that no rule covers: %s", got.body)
			}
		})
	}
}

func TestHealthz(t *testing.T) {
	key := randomAWSKeyID(t)
	cases := []struct {
		name, contentType, body string
		code                    int
		want                    string
	}{
		{"ok", "text/plain; charset=utf-8", "ok", 200, "ok"},
		{"256 bytes", "text/plain", strings.Repeat("a", 256), 200, strings.Repeat("a", 256)},
		{"257 bytes", "text/plain", strings.Repeat("a", 257), 502, ""},
		{"credential", "text/plain", "check failed: " + key, 200, "check failed: [REDACTED]"},
		{"labelled as JSON", "application/json", `"ok"`, 200, `"ok"`},
		{"other type", "text/html", "ok", 502, ""},
		{"no type", "", "ok", 502, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := responderSession(t, testResponder(t, false, nil), serve(c.contentType, c.body))
			got := do(t, s, "GET", "/healthz")
			wantAbsent(t, got, key)
			if c.code != 200 {
				wantStatus(t, got, c.code)
				return
			}
			wantOK(t, got)
			if got.body != c.want {
				t.Errorf("body = %q, want %q", got.body, c.want)
			}
			if ct := got.header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
				t.Errorf("Content-Type = %q", ct)
			}
		})
	}

	// Only the exact path is a plain-text path.
	s := responderSession(t, testResponder(t, false, nil), serve("text/plain", "ok"))
	for _, path := range []string{"/healthz/etcd", "/livez", "/readyz", "/api/v1/namespaces/healthz/pods"} {
		wantStatus(t, do(t, s, "GET", path), http.StatusBadGateway)
	}
}

func TestSecretKindSources(t *testing.T) {
	value := randomToken(t)
	secret := map[string]any{"metadata": map[string]any{"name": "a"}, "data": map[string]any{"k": b64(value)}}
	withKind := func(kind string) map[string]any {
		return map[string]any{"kind": kind, "apiVersion": "v1", "metadata": map[string]any{"name": "a"}, "data": map[string]any{"k": b64(value)}}
	}
	cases := []struct {
		name, path string
		body       any
	}{
		{"items without kind on a secrets path", "/api/v1/secrets", map[string]any{"metadata": map[string]any{}, "items": []any{secret}}},
		{"list with a false kind on a secrets path", "/api/v1/namespaces/n/secrets", map[string]any{"kind": "ConfigMapList", "items": []any{withKind("ConfigMap")}}},
		{"SecretList on another path", "/api/v1/configmaps", map[string]any{"kind": "SecretList", "apiVersion": "v1", "items": []any{secret}}},
		{"item with its own kind in another list", "/api/v1/configmaps", map[string]any{"kind": "List", "items": []any{withKind("Secret")}}},
		{"one Secret by its own kind", "/api/v1/namespaces/n/configmaps/a", withKind("Secret")},
		{"one object with a false kind on a secrets path", "/api/v1/namespaces/n/secrets/a", withKind("ConfigMap")},
		{"Table row objects on a secrets path", "/api/v1/namespaces/n/secrets", map[string]any{
			"kind": "Table", "apiVersion": "meta.k8s.io/v1",
			"columnDefinitions": []any{map[string]any{"name": "Name"}},
			"rows":              []any{map[string]any{"cells": []any{"a"}, "object": secret}},
		}},
		{"Table row objects with their own kind", "/api/v1/configmaps", map[string]any{
			"kind": "Table", "apiVersion": "meta.k8s.io/v1",
			"rows": []any{map[string]any{"cells": []any{"a"}, "object": withKind("Secret")}},
		}},
		{"secrets resource of another group with other data", "/apis/example.com/v1/namespaces/n/secrets/a", map[string]any{
			"kind": "Other", "data": []any{b64(value)}, "stringData": value,
		}},
		{"non-string values", "/api/v1/namespaces/n/secrets/a", map[string]any{
			"kind": "Secret", "data": map[string]any{"k": map[string]any{"nested": b64(value)}, "n": nil},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := responderSession(t, testResponder(t, false, nil), serveJSON(toJSON(t, c.body)))
			got := do(t, s, "GET", c.path)
			wantOK(t, got)
			wantAbsent(t, got, value)
			wantAbsent(t, got, b64(value))
			if !strings.Contains(got.body, b64("[REDACTED]")) && !strings.Contains(got.body, "[REDACTED]") {
				t.Errorf("the body has no placeholder: %s", got.body)
			}
		})
	}

	nested := map[string]any{
		"a list in a list item":                  map[string]any{"kind": "List", "items": []any{map[string]any{"kind": "SecretList", "items": []any{secret}}}},
		"items that are not an array in an item": map[string]any{"kind": "List", "items": []any{map[string]any{"kind": "SecretList", "items": map[string]any{"a": secret}}}},
		"a list in a list item of a SecretList":  map[string]any{"kind": "SecretList", "items": []any{map[string]any{"items": []any{map[string]any{"items": []any{secret}}}}}},
		"a SecretList in the status of a custom resource": map[string]any{
			"kind": "Widget", "apiVersion": "example.com/v1", "metadata": map[string]any{"name": "a"},
			"status": map[string]any{"copies": []any{map[string]any{"kind": "SecretList", "items": []any{secret}}}},
		},
		"a SecretList with items that are not an array in a custom resource": map[string]any{
			"kind": "Widget", "status": map[string]any{"copies": map[string]any{"kind": "SecretList", "items": map[string]any{"a": secret}}},
		},
	}
	for name, body := range nested {
		t.Run(name, func(t *testing.T) {
			got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(toJSON(t, body))), "GET", "/api/v1/configmaps")
			wantOK(t, got)
			wantAbsent(t, got, value)
			wantAbsent(t, got, b64(value))
			if !strings.Contains(got.body, "[REDACTED]") && !strings.Contains(got.body, b64("[REDACTED]")) {
				t.Errorf("the body has no placeholder: %s", got.body)
			}
		})
	}

	// The rules for items and rows need an array. Any other form gives 502.
	notArray := []struct {
		name, path string
		body       any
	}{
		{"items is an object on a secrets path", "/api/v1/namespaces/n/secrets", map[string]any{"kind": "SecretList", "items": map[string]any{"a": secret}}},
		{"items is an object in a SecretList on another path", "/api/v1/configmaps", map[string]any{"kind": "SecretList", "items": map[string]any{"a": secret}}},
		{"items is a string on a secrets path", "/api/v1/secrets", map[string]any{"items": b64(value)}},
		{"rows is an object on a secrets path", "/api/v1/namespaces/n/secrets", map[string]any{
			"kind": "Table", "apiVersion": "meta.k8s.io/v1", "rows": map[string]any{"a": map[string]any{"object": secret}},
		}},
	}
	for _, c := range notArray {
		t.Run(c.name, func(t *testing.T) {
			got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(toJSON(t, c.body))), "GET", c.path)
			if got.code != http.StatusBadGateway {
				t.Errorf("status code = %d, want 502", got.code)
			}
			wantAbsent(t, got, value)
			wantAbsent(t, got, b64(value))
		})
	}

	t.Run("items is null", func(t *testing.T) {
		got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(`{"kind":"SecretList","apiVersion":"v1","metadata":{},"items":null}`)), "GET", "/api/v1/secrets")
		wantOK(t, got)
		if items, ok := decodeBody(t, got.body)["items"]; !ok || items != nil {
			t.Errorf("body = %s", got.body)
		}
	})

	t.Run("a ConfigMap keeps its data", func(t *testing.T) {
		s := responderSession(t, testResponder(t, false, nil), serveJSON(toJSON(t, withKind("ConfigMap"))))
		got := do(t, s, "GET", "/api/v1/namespaces/n/configmaps/a")
		wantOK(t, got)
		if at(t, decodeBody(t, got.body), "data", "k") != b64(value) {
			t.Errorf("the ConfigMap value changed: %s", got.body)
		}
	})
}

func TestSecretDataIsBase64Placeholder(t *testing.T) {
	value, key := randomToken(t), randomAWSKeyID(t)
	lastApplied := toJSON(t, map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata":   map[string]any{"name": "a"},
		"data":       map[string]any{"token": b64(value)},
		"stringData": map[string]any{"plain": value, "empty": ""},
	})
	body := toJSON(t, map[string]any{
		"kind": "Secret", "apiVersion": "v1",
		"metadata": map[string]any{
			"name":        "a",
			"annotations": map[string]any{lastAppliedAnnotation: lastApplied, "note": "kept"},
		},
		"data":       map[string]any{"token": b64(value), "key": b64(key), "empty": ""},
		"stringData": map[string]any{"plain": value},
		"type":       "Opaque",
	})
	for _, placeholder := range []string{"[REDACTED]", "[MASKED-BY-TEST]"} {
		t.Run(placeholder, func(t *testing.T) {
			r, err := NewResponder(ResponseOptions{Detector: proxyDetector(t, false), Replacer: redact.Custom(placeholder)})
			if err != nil {
				t.Fatal(err)
			}
			got := do(t, responderSession(t, r, serveJSON(body)), "GET", "/api/v1/namespaces/n/secrets/a")
			wantOK(t, got)
			for _, v := range []string{value, b64(value), key, b64(key)} {
				wantAbsent(t, got, v)
			}
			out := decodeBody(t, got.body)
			for _, k := range []string{"token", "key"} {
				encoded, _ := at(t, out, "data", k).(string)
				decoded, err := base64.StdEncoding.DecodeString(encoded)
				if err != nil || string(decoded) != placeholder {
					t.Errorf("data.%s = %q, want the base64 form of %q", k, encoded, placeholder)
				}
			}
			if v := at(t, out, "data", "empty"); v != "" {
				t.Errorf("the empty value became %q", v)
			}
			if v := at(t, out, "stringData", "plain"); v != placeholder {
				t.Errorf("stringData.plain = %q, want %q", v, placeholder)
			}
			if v := at(t, out, "type"); v != "Opaque" {
				t.Errorf("type = %q", v)
			}
			if v := at(t, out, "metadata", "annotations", "note"); v != "kept" {
				t.Errorf("another annotation changed: %q", v)
			}
			annotation, _ := at(t, out, "metadata", "annotations", lastAppliedAnnotation).(string)
			applied := decodeBody(t, annotation)
			if v := at(t, applied, "data", "token"); v != placeholder {
				t.Errorf("the annotation data value = %q, want %q", v, placeholder)
			}
			if v := at(t, applied, "metadata", "name"); v != "a" {
				t.Errorf("the annotation lost the object name: %s", annotation)
			}
		})
	}

	t.Run("an annotation that is not JSON is replaced", func(t *testing.T) {
		body := toJSON(t, map[string]any{
			"kind": "Secret",
			"metadata": map[string]any{"annotations": map[string]any{
				lastAppliedAnnotation: `{"data":{"k":"` + b64(value) + `"}`,
			}},
		})
		got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(body)), "GET", "/api/v1/namespaces/n/secrets/a")
		wantOK(t, got)
		wantAbsent(t, got, b64(value))
	})
}

func identityObject(key string) map[string]any {
	copies := map[string]any{"rv": phoneShaped, "ip": ipShaped, "key": key}
	return map[string]any{
		"kind": "Node", "apiVersion": "v1",
		"metadata": map[string]any{
			"name":            ipShaped,
			"namespace":       key,
			"uid":             phoneShaped,
			"resourceVersion": phoneShaped,
			"generation":      json.Number(phoneShaped),
			"ownerReferences": []any{map[string]any{"apiVersion": "v1", "kind": "Node", "name": ipShaped, "uid": "3f2b8c1e-7a4d-4e9b-9c2a-5d6e7f8a9b0c"}},
			"annotations":     copies,
		},
		"spec": map[string]any{"note": "rv " + phoneShaped + " key " + key + " ip " + ipShaped},
	}
}

func checkIdentityObject(t *testing.T, obj any, key string, redactIPs bool) {
	t.Helper()
	want := identityObject(key)
	for _, path := range [][]any{
		{"kind"}, {"apiVersion"},
		{"metadata", "name"}, {"metadata", "namespace"}, {"metadata", "uid"},
		{"metadata", "resourceVersion"}, {"metadata", "generation"},
		{"metadata", "ownerReferences"},
	} {
		if got, w := at(t, obj, path...), at(t, want, path...); !reflect.DeepEqual(got, w) {
			t.Errorf("%v = %v, want %v", path, got, w)
		}
	}
	redacted := map[string]bool{"rv": true, "key": true, "ip": redactIPs}
	for name, changed := range redacted {
		got := at(t, obj, "metadata", "annotations", name)
		if changed != (got == "[REDACTED]") {
			t.Errorf("annotation %s = %v, redacted must be %v", name, got, changed)
		}
	}
	note, _ := at(t, obj, "spec", "note").(string)
	if strings.Contains(note, phoneShaped) || strings.Contains(note, key) || strings.Contains(note, ipShaped) == redactIPs {
		t.Errorf("spec.note = %q", note)
	}
}

// Owner reference fields skip the detector only when they have the shape of
// the identity they name. The API server accepts any text there.
func TestOwnerReferenceFreeTextRedacted(t *testing.T) {
	key := randomAWSKeyID(t)
	body := toJSON(t, map[string]any{
		"kind": "ConfigMap", "apiVersion": "v1",
		"metadata": map[string]any{
			"name": "c",
			"ownerReferences": []any{map[string]any{
				"apiVersion": "x/v1", "kind": key, "name": "name " + key, "uid": key,
			}},
		},
	})
	got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(body)), "GET", "/api/v1/namespaces/n/configmaps/c")
	wantOK(t, got)
	wantAbsent(t, got, key)
	if !strings.Contains(got.body, `"apiVersion":"x/v1"`) {
		t.Errorf("the identity-shaped apiVersion changed: %s", got.body)
	}
}

func TestIdentityFieldsUnchanged(t *testing.T) {
	key := randomAWSKeyID(t)
	for _, redactIPs := range []bool{false, true} {
		t.Run(fmt.Sprintf("ip rules %v", redactIPs), func(t *testing.T) {
			r := testResponder(t, redactIPs, nil)

			t.Run("object", func(t *testing.T) {
				got := do(t, responderSession(t, r, serveJSON(toJSON(t, identityObject(key)))), "GET", "/api/v1/nodes/"+ipShaped)
				wantOK(t, got)
				checkIdentityObject(t, decodeBody(t, got.body), key, redactIPs)
			})

			t.Run("list", func(t *testing.T) {
				list := map[string]any{
					"kind": "NodeList", "apiVersion": "v1",
					"metadata": map[string]any{"resourceVersion": phoneShaped, "continue": phoneShaped},
					"items":    []any{identityObject(key), identityObject(key)},
					"note":     phoneShaped,
				}
				got := do(t, responderSession(t, r, serveJSON(toJSON(t, list))), "GET", "/api/v1/nodes")
				wantOK(t, got)
				out := decodeBody(t, got.body)
				if at(t, out, "metadata", "resourceVersion") != phoneShaped || at(t, out, "metadata", "continue") != phoneShaped || at(t, out, "kind") != "NodeList" {
					t.Errorf("the list metadata changed: %s", got.body)
				}
				if at(t, out, "note") != "[REDACTED]" {
					t.Errorf("a list field outside the identity fields was not redacted: %s", got.body)
				}
				checkIdentityObject(t, at(t, out, "items", 0), key, redactIPs)
				checkIdentityObject(t, at(t, out, "items", 1), key, redactIPs)
			})

			t.Run("table", func(t *testing.T) {
				table := map[string]any{
					"kind": "Table", "apiVersion": "meta.k8s.io/v1",
					"metadata":          map[string]any{"resourceVersion": phoneShaped},
					"columnDefinitions": []any{map[string]any{"name": "Name", "type": "string"}, map[string]any{"name": "Note"}, map[string]any{"name": "name"}},
					"rows": []any{
						map[string]any{"cells": []any{ipShaped, phoneShaped, ipShaped}, "object": identityObject(key)},
						// The third cell is in a name column, but it is not
						// the name of the row object.
						map[string]any{"cells": []any{ipShaped, key, phoneShaped}, "object": identityObject(key)},
						// A row with no object has no name to compare with.
						map[string]any{"cells": []any{phoneShaped, "", ""}},
					},
				}
				got := do(t, responderSession(t, r, serveJSON(toJSON(t, table))), "GET", "/api/v1/nodes")
				wantOK(t, got)
				out := decodeBody(t, got.body)
				if at(t, out, "metadata", "resourceVersion") != phoneShaped {
					t.Errorf("the table resourceVersion changed: %s", got.body)
				}
				wantCells := [][]any{{ipShaped, "[REDACTED]", ipShaped}, {ipShaped, "[REDACTED]", "[REDACTED]"}, {"[REDACTED]", "", ""}}
				for i, want := range wantCells {
					if cells := at(t, out, "rows", i, "cells"); !reflect.DeepEqual(cells, want) {
						t.Errorf("row %d cells = %v, want %v", i, cells, want)
					}
				}
				checkIdentityObject(t, at(t, out, "rows", 0, "object"), key, redactIPs)
			})

			t.Run("named object with an items field", func(t *testing.T) {
				// A get of one object does not return a list, so the names
				// under items are not identity fields.
				body := map[string]any{"kind": "Widget", "items": []any{map[string]any{"metadata": map[string]any{"name": phoneShaped}}}}
				got := do(t, responderSession(t, r, serveJSON(toJSON(t, body))), "GET", "/apis/example.com/v1/namespaces/n/widgets/a")
				wantOK(t, got)
				if at(t, decodeBody(t, got.body), "items", 0, "metadata", "name") != "[REDACTED]" {
					t.Errorf("a nested name skipped the detector: %s", got.body)
				}
			})
		})
	}
}

func loadFixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The fixtures were captured from a kind cluster. Their Secret values are
// the plain words below. A test swaps them for values that it generates.
var fixtureWords = []string{"fixture-value-one", "fixture value two", "fixture-value-three", "fixture-value-four"}

// withGeneratedSecrets replaces the fixture words, and their base64 forms,
// with generated values. It returns the new text and the values.
func withGeneratedSecrets(t *testing.T, fixture string) (string, []string) {
	t.Helper()
	values := []string{randomAWSKeyID(t), "note " + randomToken(t), randomToken(t), randomToken(t)}
	for i, word := range fixtureWords {
		fixture = strings.ReplaceAll(fixture, word, values[i])
		fixture = strings.ReplaceAll(fixture, b64(word), b64(values[i]))
	}
	return fixture, values
}

func wantNoSecretValue(t *testing.T, got result, values []string) {
	t.Helper()
	for _, v := range values {
		wantAbsent(t, got, v)
		wantAbsent(t, got, b64(v))
		wantAbsent(t, got, strings.TrimRight(b64(v), "="))
		escaped := toJSON(t, v)
		wantAbsent(t, got, escaped[1:len(escaped)-1])
	}
}

// collect returns the string at metadata[key] of every object in the JSON
// lines of text.
func collect(t *testing.T, text, key string) []string {
	t.Helper()
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch val := v.(type) {
		case []any:
			for _, child := range val {
				walk(child)
			}
		case map[string]any:
			if md, ok := val["metadata"].(map[string]any); ok {
				if s, ok := md[key].(string); ok {
					out = append(out, s)
				}
			}
			for _, child := range val {
				walk(child)
			}
		}
	}
	dec := json.NewDecoder(strings.NewReader(text))
	for dec.More() {
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		walk(v)
	}
	sort.Strings(out)
	return out
}

func TestFixturesRedactSecrets(t *testing.T) {
	cases := []struct {
		file, path string
		// present are the fixture words that the capture holds.
		present []int
	}{
		{"secret_list.json", "/api/v1/namespaces/wick-fixture/secrets", []int{0, 1, 2}},
		{"secret_table.json", "/api/v1/namespaces/wick-fixture/secrets", []int{0, 1, 2}},
		{"secret_table_object.json", "/api/v1/namespaces/wick-fixture/secrets?includeObject=Object", []int{0, 1, 2}},
		{"secret_watch.jsonl", "/api/v1/namespaces/wick-fixture/secrets?watch=true", []int{0, 1, 2, 3}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			fixture, values := withGeneratedSecrets(t, loadFixture(t, c.file))
			for _, i := range c.present {
				if !strings.Contains(fixture, values[i]) && !strings.Contains(fixture, b64(values[i])) {
					t.Fatalf("the fixture does not hold value %d, so it does not test it", i)
				}
			}
			s := responderSession(t, testResponder(t, false, nil), serveJSON(fixture))
			got := do(t, s, "GET", c.path)
			wantOK(t, got)
			wantNoSecretValue(t, got, values)

			lines := strings.Split(strings.TrimSpace(got.body), "\n")
			want := 1
			if strings.HasSuffix(c.file, ".jsonl") {
				want = strings.Count(strings.TrimSpace(fixture), "\n") + 1
			}
			if len(lines) != want {
				t.Fatalf("the output has %d JSON lines, want %d", len(lines), want)
			}
			for _, line := range lines {
				decodeBody(t, line)
			}
			if !strings.Contains(got.body, b64("[REDACTED]")) && c.file != "secret_table.json" {
				t.Errorf("the output has no base64 placeholder")
			}
			for _, key := range []string{"name", "namespace", "resourceVersion", "uid"} {
				want, have := collect(t, fixture, key), collect(t, got.body, key)
				if len(want) == 0 || !reflect.DeepEqual(want, have) {
					t.Errorf("metadata.%s values = %v, want %v", key, have, want)
				}
			}
			for _, keep := range []string{"ledger-creds", "cache-creds", "wick-fixture", "DATABASE_URL", "Opaque"} {
				if !strings.Contains(got.body, keep) {
					t.Errorf("the output lost %q", keep)
				}
			}
		})
	}
}

func TestPodFixturesKeepDiagnostics(t *testing.T) {
	for _, file := range []string{"pod_list.json", "pod_table.json"} {
		t.Run(file, func(t *testing.T) {
			fixture := loadFixture(t, file)
			s := responderSession(t, testResponder(t, false, nil), serveJSON(fixture))
			got := do(t, s, "GET", "/api/v1/namespaces/wick-fixture/pods")
			wantOK(t, got)
			var want, have any
			if err := json.Unmarshal([]byte(fixture), &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(got.body), &have); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(want, have) {
				t.Errorf("a pod response with no sensitive value changed:\n%s", got.body)
			}
		})
	}
}

func TestObjectKeysGoThroughTheDetector(t *testing.T) {
	key := randomAWSKeyID(t)
	body := toJSON(t, map[string]any{
		"kind": "ConfigMap", "metadata": map[string]any{"name": "a"},
		"data": map[string]any{
			key:                           "one",
			"prefix " + key:               "two",
			`k:{"ip":"` + ipShaped + `"}`: "three",
			"f:" + ipShaped:               "four",
			"plain.conf":                  "five",
		},
	})
	got := do(t, responderSession(t, testResponder(t, true, nil), serveJSON(body)), "GET", "/api/v1/namespaces/n/configmaps/a")
	wantOK(t, got)
	wantAbsent(t, got, key)
	wantAbsent(t, got, ipShaped)
	data, _ := at(t, decodeBody(t, got.body), "data").(map[string]any)
	if len(data) != 5 || data["plain.conf"] != "five" || data["[REDACTED]"] != "one" || data["prefix [REDACTED]"] != "two" {
		t.Errorf("data = %v", data)
	}

	// A Secret key that the detector changes still gets its masked value.
	body = toJSON(t, map[string]any{"kind": "Secret", "data": map[string]any{key: b64(key), ipShaped: b64(key)}})
	got = do(t, responderSession(t, testResponder(t, true, nil), serveJSON(body)), "GET", "/api/v1/namespaces/n/secrets/a")
	wantOK(t, got)
	wantAbsent(t, got, key)
	wantAbsent(t, got, b64(key))
	data, _ = at(t, decodeBody(t, got.body), "data").(map[string]any)
	if len(data) != 2 || data["[REDACTED]"] != b64("[REDACTED]") || data["[REDACTED] (2)"] != b64("[REDACTED]") {
		t.Errorf("data = %v", data)
	}
}

func TestOpenAPIFixtureUnchanged(t *testing.T) {
	doc := loadFixture(t, "openapi_policy_v1.json")
	got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(doc)), "GET", "/openapi/v3/apis/policy/v1")
	wantOK(t, got)
	var want, have any
	if err := json.Unmarshal([]byte(doc), &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(got.body), &have); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, have) {
		t.Errorf("an OpenAPI document with no sensitive value changed")
	}
}

func TestIPPolicy(t *testing.T) {
	var list map[string]any
	if err := json.Unmarshal([]byte(loadFixture(t, "pod_list.json")), &list); err != nil {
		t.Fatal(err)
	}
	podIP, _ := at(t, list, "items", 0, "status", "podIP").(string)
	hostIP, _ := at(t, list, "items", 0, "status", "hostIP").(string)
	if podIP == "" || hostIP == "" {
		t.Fatal("the fixture has no pod IP or host IP")
	}
	at(t, list, "items", 0, "metadata").(map[string]any)["name"] = ipShaped
	body := toJSON(t, list)

	for _, redactIPs := range []bool{false, true} {
		t.Run(fmt.Sprintf("ip rules %v", redactIPs), func(t *testing.T) {
			got := do(t, responderSession(t, testResponder(t, redactIPs, nil), serveJSON(body)), "GET", "/api/v1/namespaces/wick-fixture/pods")
			wantOK(t, got)
			out := decodeBody(t, got.body)
			wantPod, wantHost := podIP, hostIP
			if redactIPs {
				wantPod, wantHost = "[REDACTED]", "[REDACTED]"
			}
			if v := at(t, out, "items", 0, "status", "podIP"); v != wantPod {
				t.Errorf("status.podIP = %v, want %v", v, wantPod)
			}
			if v := at(t, out, "items", 0, "status", "hostIP"); v != wantHost {
				t.Errorf("status.hostIP = %v, want %v", v, wantHost)
			}
			if v := at(t, out, "items", 0, "metadata", "name"); v != ipShaped {
				t.Errorf("metadata.name = %v, want %v", v, ipShaped)
			}
			if strings.Contains(got.body, podIP) == redactIPs {
				t.Errorf("the pod IP in the body does not match the policy")
			}
		})
	}
}

func TestConcurrentResponsesShareDetector(t *testing.T) {
	d := proxyDetector(t, false)
	if err := d.SetCustomPatterns([]detect.CustomPattern{{Name: "test-ticket", Regex: `wickticket-[0-9a-f]+`}}); err != nil {
		t.Fatal(err)
	}
	r, err := NewResponder(ResponseOptions{Detector: d, Replacer: redact.Redacted})
	if err != nil {
		t.Fatal(err)
	}
	key, value := randomAWSKeyID(t), randomToken(t)
	ticket := "wickticket-" + randomToken(t)
	fixture, values := withGeneratedSecrets(t, loadFixture(t, "secret_list.json"))
	handler := func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/secrets") {
			serveJSON(fixture)(w, req)
			return
		}
		serveJSON(toJSON(t, map[string]any{
			"kind": "ConfigMap", "metadata": map[string]any{"name": "a"},
			"data": map[string]any{"key": key, "ticket": "see " + ticket, "plain": value},
		}))(w, req)
	}
	s := responderSession(t, r, http.HandlerFunc(handler))

	var wg sync.WaitGroup
	results := make([]result, 24)
	for i := range results {
		wg.Go(func() {
			path := "/api/v1/namespaces/n/configmaps/a"
			if i%2 == 0 {
				path = "/api/v1/namespaces/wick-fixture/secrets"
			}
			results[i] = do(t, s, "GET", path)
		})
	}
	wg.Wait()
	for i, got := range results {
		wantOK(t, got)
		if i%2 == 0 {
			wantNoSecretValue(t, got, values)
			continue
		}
		wantAbsent(t, got, key)
		wantAbsent(t, got, ticket)
		out := decodeBody(t, got.body)
		if at(t, out, "data", "plain") != value || at(t, out, "data", "ticket") != "see [REDACTED]" {
			t.Errorf("response %d: %s", i, got.body)
		}
	}
}

func TestOpenAPIScan(t *testing.T) {
	key := randomAWSKeyID(t)
	doc := toJSON(t, map[string]any{
		"openapi": "3.0.0",
		"components": map[string]any{"schemas": map[string]any{"com.example.v1.Widget": map[string]any{
			"description": "Widget is a test resource.",
			"properties": map[string]any{"token": map[string]any{
				"type": "string", "default": key, "example": "token " + key, "description": "The access token.",
			}},
		}}},
	})
	for _, contentType := range []string{"application/json", "text/plain; charset=utf-8", "application/com.github.proto-openapi.spec.v2@v1.0+protobuf", ""} {
		for _, path := range []string{"/openapi/v3/apis/example.com/v1", "/openapi/v3/apis/example.com/v1?hash=ABC", "/openapi/v2"} {
			t.Run(contentType+" "+path, func(t *testing.T) {
				got := do(t, responderSession(t, testResponder(t, false, nil), serve(contentType, doc)), "GET", path)
				wantOK(t, got)
				wantAbsent(t, got, key)
				out := decodeBody(t, got.body)
				field := at(t, out, "components", "schemas", "com.example.v1.Widget", "properties", "token")
				if at(t, field, "default") != "[REDACTED]" || at(t, field, "example") != "token [REDACTED]" || at(t, field, "description") != "The access token." {
					t.Errorf("the schema field = %v", field)
				}
				if ct := got.header.Get("Content-Type"); ct != "application/json" {
					t.Errorf("Content-Type = %q", ct)
				}
			})
		}
	}

	t.Run("the index keeps its links", func(t *testing.T) {
		index := loadFixture(t, "openapi_index.json")
		got := do(t, responderSession(t, testResponder(t, true, nil), serve("text/plain; charset=utf-8", index)), "GET", "/openapi/v3")
		wantOK(t, got)
		var want, have any
		if err := json.Unmarshal([]byte(index), &want); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(got.body), &have); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(want, have) {
			t.Errorf("the index changed: %s", got.body)
		}
		if n := strings.Count(got.body, "?hash="); n < 10 {
			t.Errorf("the index has %d links", n)
		}
	})

	t.Run("an index value that is not a link goes through the detector", func(t *testing.T) {
		digest := sha512.Sum512([]byte(key))
		hash := fmt.Sprintf("%X", digest)
		index := toJSON(t, map[string]any{"paths": map[string]any{
			"api":    map[string]any{"serverRelativeURL": "/openapi/v3/api?hash=" + hash},
			"apis":   map[string]any{"serverRelativeURL": "https://example.com/" + key, "note": key},
			"apis/a": map[string]any{"serverRelativeURL": "/openapi/v3/apis/a?hash=" + key},
		}})
		got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(index)), "GET", "/openapi/v3")
		wantOK(t, got)
		out := decodeBody(t, got.body)
		if at(t, out, "paths", "api", "serverRelativeURL") != "/openapi/v3/api?hash="+hash {
			t.Errorf("a link changed: %s", got.body)
		}
		wantAbsent(t, got, key)
		if at(t, out, "paths", "apis/a", "serverRelativeURL") != "/openapi/v3/apis/a?hash=[REDACTED]" {
			t.Errorf("a hash that is not a SHA-512 digest skipped the detector: %s", got.body)
		}
	})
}

func TestResponseHeaderAllowlist(t *testing.T) {
	value := randomToken(t)
	allowed := map[string]bool{
		"Audit-Id": true, "Cache-Control": true, "Date": true, "Etag": true, "Expires": true,
		"Last-Modified": true, "Retry-After": true, "Vary": true,
		"X-Kubernetes-Pf-Flowschema-Uid": true, "X-Kubernetes-Pf-Prioritylevel-Uid": true,
		"Content-Type": true, "Content-Length": true, "X-Content-Type-Options": true,
	}
	upstream := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			h := w.Header()
			h.Set("Trailer", "X-Leak")
			h.Set("Content-Type", "application/json")
			for _, name := range []string{"Set-Cookie", "Location", "Warning", "X-Secret", "Www-Authenticate", "Link", "Content-Location", "X-Leak"} {
				h.Set(name, value)
			}
			h.Set("Etag", `"`+value+`"`)
			h.Set("Audit-Id", "audit-1")
			h.Set("Cache-Control", "no-cache, private")
			h.Set("Vary", "Accept")
			h.Set("Retry-After", strings.Repeat("9", 300))
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
			h.Set("X-Leak", value)
		}
	}
	check := func(t *testing.T, got result) {
		t.Helper()
		for name, values := range got.header {
			if !allowed[name] {
				t.Errorf("the agent received the header %s: %v", name, values)
			}
		}
		if got.header.Get("Audit-Id") != "audit-1" || got.header.Get("Vary") != "Accept" || got.header.Get("Etag") != `"`+value+`"` {
			t.Errorf("an allowed header is missing: %v", got.header)
		}
		if got.header.Get("Retry-After") != "" {
			t.Errorf("a header value over the length limit was forwarded")
		}
		if got.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q", got.header.Get("X-Content-Type-Options"))
		}
	}
	body := `{"kind":"PodList","apiVersion":"v1","items":[]}`

	t.Run("200", func(t *testing.T) {
		got := do(t, responderSession(t, testResponder(t, false, nil), upstream(200, body)), "GET", "/api/v1/pods")
		wantOK(t, got)
		check(t, got)
	})
	t.Run("404 status", func(t *testing.T) {
		notFound := `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"pods \"a\" not found","reason":"NotFound","code":404}`
		got := do(t, responderSession(t, testResponder(t, false, nil), upstream(404, notFound)), "GET", "/api/v1/namespaces/n/pods/a")
		if got.code != 404 || at(t, decodeBody(t, got.body), "reason") != "NotFound" {
			t.Fatalf("got %d: %s", got.code, got.body)
		}
		check(t, got)
	})
	t.Run("watch", func(t *testing.T) {
		got := do(t, responderSession(t, testResponder(t, false, nil), upstream(200, `{"type":"BOOKMARK","object":{"kind":"Pod","metadata":{"resourceVersion":"5"}}}`)), "GET", "/api/v1/pods?watch=true")
		wantOK(t, got)
		check(t, got)
		if got.header.Get("Content-Length") != "" {
			t.Errorf("a watch has a Content-Length")
		}
	})
	t.Run("HEAD", func(t *testing.T) {
		got := do(t, responderSession(t, testResponder(t, false, nil), upstream(200, body)), "HEAD", "/api/v1/pods")
		wantOK(t, got)
		for name := range got.header {
			if !allowed[name] {
				t.Errorf("the agent received the header %s", name)
			}
		}
	})
	for _, code := range []int{204, 304} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			got := do(t, responderSession(t, testResponder(t, false, nil), upstream(code, "")), "GET", "/api/v1/pods")
			if got.code != code || got.body != "" {
				t.Fatalf("got %d with body %q", got.code, got.body)
			}
			for name := range got.header {
				if !allowed[name] {
					t.Errorf("the agent received the header %s", name)
				}
			}
		})
	}
	for _, code := range []int{301, 302, 307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			got := do(t, responderSession(t, testResponder(t, false, nil), upstream(code, body)), "GET", "/openapi/v3/apis/apps/v1")
			wantStatus(t, got, http.StatusBadGateway)
			wantAbsent(t, got, value)
		})
	}
}

// The session drops trailers. This test repeats that check with the real
// response stage, which reads the body before the agent does.
func TestResponderDropsTrailers(t *testing.T) {
	value := randomToken(t)
	bodies := map[string]string{
		"/api/v1/pods":            `{"kind":"PodList","apiVersion":"v1","items":[]}`,
		"/api/v1/pods?watch=true": `{"type":"BOOKMARK","object":{"kind":"Pod","metadata":{"resourceVersion":"5"}}}`,
	}
	for path, body := range bodies {
		t.Run(path, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Trailer", "X-Leak")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, body)
				w.Header().Set("X-Leak", value)
				w.Header().Set(http.TrailerPrefix+"X-Unannounced", value)
			})
			s := responderSession(t, testResponder(t, false, nil), handler)
			req, err := http.NewRequest("GET", "https://"+s.Addr()+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+s.Token())
			resp, err := sessionClient(t, s).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || len(got) == 0 {
				t.Fatalf("status code = %d; body: %s", resp.StatusCode, got)
			}
			if len(resp.Trailer) != 0 {
				t.Errorf("the agent received trailers: %v", resp.Trailer)
			}
			for name, values := range resp.Header {
				if strings.Contains(strings.Join(values, ","), value) {
					t.Errorf("header %s carries the trailer value", name)
				}
			}
		})
	}
}

// holdUpstream sends the response headers and then waits for release before
// it sends the body, so the response stage holds its slot.
type holdUpstream struct {
	release chan struct{}
	started atomic.Int64
}

func (h *holdUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if !r.URL.Query().Has("hold") {
		_, _ = io.WriteString(w, `{"kind":"PodList","apiVersion":"v1","items":[]}`)
		return
	}
	if r.URL.Query().Has("watch") {
		_, _ = io.WriteString(w, `{"type":"BOOKMARK","object":{"kind":"Pod","metadata":{"resourceVersion":"5"}}}`+"\n")
	}
	w.(http.Flusher).Flush()
	h.started.Add(1)
	select {
	case <-h.release:
	case <-r.Context().Done():
	}
	if !r.URL.Query().Has("watch") {
		_, _ = io.WriteString(w, `{"kind":"PodList","apiVersion":"v1","items":[]}`)
	}
}

func wantTooMany(t *testing.T, got result) {
	t.Helper()
	st := wantStatus(t, got, http.StatusTooManyRequests)
	if st.Reason != "TooManyRequests" || got.header.Get("Retry-After") != "1" {
		t.Errorf("the 429 response has reason %q and Retry-After %q", st.Reason, got.header.Get("Retry-After"))
	}
}

func TestRegularLimit(t *testing.T) {
	up := &holdUpstream{release: make(chan struct{})}
	s := responderSession(t, testResponder(t, false, nil), up)

	var wg sync.WaitGroup
	held := make([]result, maxRegularRequests)
	for i := range held {
		wg.Go(func() { held[i] = do(t, s, "GET", "/api/v1/pods?hold=1") })
	}
	// The slot is taken when the upstream headers arrive, shortly after the
	// handler starts.
	deadline := time.Now().Add(20 * time.Second)
	var got result
	for {
		if up.started.Load() == maxRegularRequests {
			if got = do(t, s, "GET", "/api/v1/pods"); got.code == http.StatusTooManyRequests {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no 429 with %d responses in progress; last code %d", up.started.Load(), got.code)
		}
		time.Sleep(10 * time.Millisecond)
	}
	wantTooMany(t, got)
	wantTooMany(t, do(t, s, "GET", "/openapi/v3"))
	if head := do(t, s, "HEAD", "/api/v1/pods"); head.code != http.StatusTooManyRequests || head.body != "" {
		t.Errorf("HEAD over the limit: code %d, body %q", head.code, head.body)
	}

	close(up.release)
	wg.Wait()
	for _, h := range held {
		wantOK(t, h)
	}
	wantOK(t, do(t, s, "GET", "/api/v1/pods"))
}

// openStream sends a request and returns the response with its body open.
func openStream(t *testing.T, s *Session, target string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+s.Addr()+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	client := sessionClient(t, s)
	client.Timeout = 0
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestStreamSlotsDoNotBlockReads(t *testing.T) {
	up := &holdUpstream{release: make(chan struct{})}
	s := responderSession(t, testResponder(t, false, nil), up)

	client := sessionClient(t, s)
	client.Timeout = 0
	streams := make([]*http.Response, maxStreamRequests)
	var wg sync.WaitGroup
	for i := range streams {
		wg.Go(func() {
			// The timer ends only a stream that has no first event in time.
			// A stream that has its first event stays open.
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			timer := time.AfterFunc(30*time.Second, cancel)
			defer timer.Stop()
			req, err := http.NewRequestWithContext(ctx, "GET", "https://"+s.Addr()+"/api/v1/pods?watch=true&hold=1", nil)
			if err != nil {
				t.Error(err)
				return
			}
			req.Header.Set("Authorization", "Bearer "+s.Token())
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("watch %d did not open within 30 seconds: %v", i, err)
				return
			}
			t.Cleanup(func() { resp.Body.Close() })
			streams[i] = resp
			// The first event proves that the response stage runs the stream.
			if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
				t.Errorf("watch %d had no first event within 30 seconds: %v", i, err)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}

	wantTooMany(t, do(t, s, "GET", "/api/v1/pods?watch=true&hold=1"))
	wantTooMany(t, do(t, s, "GET", "/api/v1/watch/pods"))
	for range 3 {
		wantOK(t, do(t, s, "GET", "/api/v1/pods"))
	}

	// A closed watch frees its slot.
	streams[0].Body.Close()
	deadline := time.Now().Add(20 * time.Second)
	for {
		// The open gets the rest of the retry time. The context ends with
		// the test, so the body stays open until cleanup.
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		timer := time.AfterFunc(time.Until(deadline), cancel)
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+s.Addr()+"/api/v1/pods?watch=true&hold=1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+s.Token())
		resp, err := client.Do(req)
		timer.Stop()
		if err != nil {
			t.Fatalf("a watch did not open before the retry deadline: %v", err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode == http.StatusOK {
			break
		}
		resp.Body.Close()
		if time.Now().After(deadline) {
			t.Fatal("a closed watch did not free its slot")
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(up.release)
}

func TestBodyLimit(t *testing.T) {
	const limit = 1 << 20
	marker := randomToken(t)
	// stream writes a JSON object of about size bytes in small parts.
	stream := func(size int, declare bool) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			part := `"` + strings.Repeat("a", 1000) + `",`
			n := size / len(part)
			head, tail := `{"kind":"PodList","note":"`+marker+`","items":[`, `""]}`
			if declare {
				w.Header().Set("Content-Length", fmt.Sprint(len(head)+n*len(part)+len(tail)))
			}
			_, _ = io.WriteString(w, head)
			for range n {
				if _, err := io.WriteString(w, part); err != nil {
					return
				}
			}
			_, _ = io.WriteString(w, tail)
		}
	}
	small := func(l *limits) { l.body = limit }

	for _, declare := range []bool{false, true} {
		t.Run(fmt.Sprintf("content length %v", declare), func(t *testing.T) {
			s := responderSession(t, testResponder(t, false, small), stream(limit+4096, declare))
			for _, path := range []string{"/api/v1/pods", "/openapi/v2"} {
				got := do(t, s, "GET", path)
				st := wantStatus(t, got, http.StatusBadGateway)
				wantAbsent(t, got, marker)
				if !strings.Contains(st.Message, "limit") {
					t.Errorf("the message does not name the limit: %q", st.Message)
				}
			}
		})
	}
	t.Run("under the limit", func(t *testing.T) {
		s := responderSession(t, testResponder(t, false, small), stream(limit-4096, false))
		wantOK(t, do(t, s, "GET", "/api/v1/pods"))
	})
}

func TestInFlightBytesLimit(t *testing.T) {
	marker := randomToken(t)
	small := func(l *limits) { l.inFlight = 2048 }
	pad := strings.Repeat("a", 4096)

	t.Run("buffered", func(t *testing.T) {
		handler := func(w http.ResponseWriter, r *http.Request) {
			body := `{"kind":"PodList","items":[]}`
			if r.URL.Query().Has("big") {
				body = `{"kind":"PodList","note":"` + marker + pad + `"}`
			}
			serveJSON(body)(w, r)
		}
		s := responderSession(t, testResponder(t, false, small), http.HandlerFunc(handler))
		got := do(t, s, "GET", "/api/v1/pods?big=1")
		wantTooMany(t, got)
		wantAbsent(t, got, marker)
		// The bytes of the refused response are free again.
		for range 3 {
			wantOK(t, do(t, s, "GET", "/api/v1/pods"))
		}
	})

	t.Run("watch", func(t *testing.T) {
		events := `{"type":"ADDED","object":{"kind":"Pod","metadata":{"name":"a"}}}` + "\n" +
			`{"type":"ADDED","object":{"kind":"Pod","metadata":{"name":"` + marker + pad + `"}}}` + "\n" +
			`{"type":"ADDED","object":{"kind":"Pod","metadata":{"name":"after-` + marker + `"}}}` + "\n"
		s := responderSession(t, testResponder(t, false, small), serveJSON(events))
		got := do(t, s, "GET", "/api/v1/pods?watch=true")
		wantOK(t, got)
		wantAbsent(t, got, marker)
		wantStreamError(t, got.body, 1)
	})
}

// wantStreamError checks that the stream has the given number of events and
// then ends with one ERROR event from the proxy.
func wantStreamError(t *testing.T, body string, events int) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) != events+1 {
		t.Fatalf("the stream has %d lines, want %d events and one error: %s", len(lines), events, body)
	}
	last := decodeBody(t, lines[len(lines)-1])
	message, _ := at(t, last, "object", "message").(string)
	if last["type"] != "ERROR" || at(t, last, "object", "kind") != "Status" || !strings.HasPrefix(message, "wick: ") {
		t.Errorf("the last event is not an ERROR event from the proxy: %s", lines[len(lines)-1])
	}
}

func TestRedactedKeyCollisionsStayLinear(t *testing.T) {
	const n = 2000
	r := redactor{}.forResponse()
	for i := range n {
		r.keys[fmt.Sprintf("key-%d", i)] = "[REDACTED]"
	}
	r.keys["[REDACTED] (3)"] = "[REDACTED] (3)"
	var out map[string]any
	allocs := testing.AllocsPerRun(1, func() {
		out = make(map[string]any, n+1)
		out["[REDACTED] (3)"] = "taken"
		for i := range n {
			out[fmt.Sprintf("key-%d", i)] = i
		}
		r.redactKeys(out)
	})
	if len(out) != n+1 || out["[REDACTED] (3)"] != "taken" {
		t.Fatalf("keys were lost or overwritten: %d keys, (3) = %v", len(out), out["[REDACTED] (3)"])
	}
	for i := range n {
		name := "[REDACTED]"
		if i > 0 {
			name = fmt.Sprintf("[REDACTED] (%d)", i+1)
			if i >= 2 {
				name = fmt.Sprintf("[REDACTED] (%d)", i+2)
			}
		}
		if _, ok := out[name]; !ok {
			t.Fatalf("no key %q", name)
		}
	}
	// A search that starts at suffix 2 for every key makes about n*n/2 new
	// names.
	if allocs > 50*n {
		t.Errorf("redactKeys made %.0f allocations for %d colliding keys", allocs, n)
	}
}

func TestResponderRedactsPodLogs(t *testing.T) {
	key := randomAWSKeyID(t)
	logs := "start\ntoken " + key + "\nnode " + ipShaped + "\ntail " + key
	var query atomic.Value
	handler := func(w http.ResponseWriter, r *http.Request) {
		query.Store(r.URL.RawQuery)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, logs)
	}
	// Config.Redact is not the detector of the session, so a log line that
	// went through it would hold its marker.
	session := func(t *testing.T, r *Responder, handler http.Handler) *Session {
		return startSession(t, Config{
			Upstream: startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)}),
			Response: r.Handle,
			Redact:   func(string) string { return "config-redact" },
		})
	}

	t.Run("plain log", func(t *testing.T) {
		got := do(t, session(t, testResponder(t, true, nil), http.HandlerFunc(handler)), "GET", podLogPath+"?container=app")
		wantOK(t, got)
		wantAbsent(t, got, key)
		if want := "start\ntoken [REDACTED]\nnode [REDACTED]\ntail [REDACTED]"; got.body != want {
			t.Errorf("body = %q, want %q", got.body, want)
		}
		if ct := got.header.Get("Content-Type"); ct != "text/plain" || got.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("Content-Type = %q, X-Content-Type-Options = %q", ct, got.header.Get("X-Content-Type-Options"))
		}
	})

	t.Run("limitBytes drops the last partial line", func(t *testing.T) {
		got := do(t, session(t, testResponder(t, false, nil), http.HandlerFunc(handler)), "GET", podLogPath+"?follow=true&limitBytes=4096")
		wantOK(t, got)
		wantAbsent(t, got, key)
		if q, _ := query.Load().(string); q != "follow=true&limitBytes=4096" {
			t.Errorf("the upstream query = %q", q)
		}
		if want := "start\ntoken [REDACTED]\nnode " + ipShaped + "\n" + incompleteLineMarker; !strings.HasPrefix(got.body, want) {
			t.Errorf("body = %q, want the prefix %q", got.body, want)
		}
	})

	t.Run("an error Status keeps its JSON content type", func(t *testing.T) {
		errorBody := `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"container app token ` + key + `","code":400}` + "\n"
		handler := func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, errorBody)
		}
		got := do(t, session(t, testResponder(t, false, nil), http.HandlerFunc(handler)), "GET", podLogPath)
		if got.code != http.StatusBadRequest || got.header.Get("Content-Type") != "application/json" {
			t.Fatalf("got %d with Content-Type %q: %s", got.code, got.header.Get("Content-Type"), got.body)
		}
		wantAbsent(t, got, key)
		if !strings.Contains(got.body, "container app token [REDACTED]") {
			t.Errorf("body = %q", got.body)
		}
	})

	t.Run("another content type returns 502", func(t *testing.T) {
		got := do(t, session(t, testResponder(t, false, nil), serve("text/html", logs)), "GET", podLogPath)
		wantStatus(t, got, http.StatusBadGateway)
		wantAbsent(t, got, key)
	})
}

func TestResponderRejectsPartialContent(t *testing.T) {
	marker := randomToken(t)
	body := `{"kind":"Pod","metadata":{"name":"a"},"note":"` + marker + `"}`
	for name, handler := range map[string]http.HandlerFunc{
		"206": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, body)
		},
		"Content-Range on a 200": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/*", len(body)-1))
			_, _ = io.WriteString(w, body)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := responderSession(t, testResponder(t, false, nil), handler)
			for _, path := range []string{"/api/v1/namespaces/n/pods/a", "/openapi/v2", podLogPath} {
				got := do(t, s, "GET", path, "Range", "bytes=0-10")
				wantStatus(t, got, http.StatusBadGateway)
				wantAbsent(t, got, marker)
			}
		})
	}
}

func TestKeyCacheByteLimit(t *testing.T) {
	r := redactor{detector: proxyDetector(t, false), replacer: redact.Redacted}.forResponse()
	big := strings.Repeat("k", maxCachedKeyBytes/4)
	for i := range 4 {
		r.key(fmt.Sprintf("%d%s", i, big))
	}
	if r.keyBytes > maxCachedKeyBytes || len(r.keys) != 1 {
		t.Errorf("the cache holds %d keys and %d bytes, want 1 key and at most %d bytes", len(r.keys), r.keyBytes, maxCachedKeyBytes)
	}
	// A short key still fits after a long key was not cached.
	r.key("short")
	if _, ok := r.keys["short"]; !ok {
		t.Error("a short key was not cached")
	}
	key := randomAWSKeyID(t)
	if got := r.key(key + " " + big); got != "[REDACTED] "+big {
		t.Errorf("a key that is not cached was not redacted: %.40s", got)
	}
}

// Helm keeps releases in ConfigMaps with its ConfigMap driver. The release is
// a gzip and base64 payload, so the detector cannot see the values in it. An
// unfiltered list or watch of ConfigMaps must not return it.
func TestHelmReleaseConfigMapsMasked(t *testing.T) {
	payload := b64("H4sI" + randomToken(t) + randomToken(t))
	plain := randomToken(t)
	release := func(labels map[string]any, name string) map[string]any {
		return map[string]any{
			"metadata":   map[string]any{"name": name, "namespace": "apps", "labels": labels},
			"data":       map[string]any{"release": payload},
			"binaryData": map[string]any{"chart": payload},
		}
	}
	other := map[string]any{
		"metadata": map[string]any{"name": "settings", "namespace": "apps"},
		"data":     map[string]any{"mode": plain},
	}
	list := toJSON(t, map[string]any{
		"kind": "ConfigMapList", "apiVersion": "v1", "metadata": map[string]any{},
		"items": []any{
			release(map[string]any{"owner": "helm", "name": "web"}, "sh.helm.release.v1.web.v3"),
			release(map[string]any{"OWNER": "TILLER", "NAME": "api"}, "api.v7"),
			release(nil, "sh.helm.release.v1.db.v1"),
			other,
		},
	})
	got := do(t, responderSession(t, testResponder(t, false, nil), serveJSON(list)), "GET", "/api/v1/namespaces/apps/configmaps")
	wantOK(t, got)
	wantAbsent(t, got, payload)
	body := decodeBody(t, got.body)
	for i := range 3 {
		if v := at(t, body, "items", i, "data", "release"); v != "[REDACTED]" {
			t.Errorf("items[%d].data.release = %v, want [REDACTED]", i, v)
		}
		if v := at(t, body, "items", i, "binaryData", "chart"); v != b64("[REDACTED]") {
			t.Errorf("items[%d].binaryData.chart = %v, want the base64 placeholder", i, v)
		}
	}
	if v := at(t, body, "items", 3, "data", "mode"); v != plain {
		t.Errorf("an ordinary ConfigMap changed: data.mode = %v", v)
	}

	event := toJSON(t, map[string]any{"type": "ADDED", "object": map[string]any{
		"kind": "ConfigMap", "apiVersion": "v1",
		"metadata": map[string]any{"name": "sh.helm.release.v1.web.v4", "namespace": "apps", "labels": map[string]any{"owner": "helm"}},
		"data":     map[string]any{"release": payload},
	}})
	got = do(t, responderSession(t, testResponder(t, false, nil), serveJSON(event+"\n")), "GET", "/api/v1/namespaces/apps/configmaps?watch=true")
	wantOK(t, got)
	wantAbsent(t, got, payload)

	// A custom resource can embed a ConfigMap list in its status.
	cr := toJSON(t, map[string]any{
		"kind": "Backup", "apiVersion": "example.com/v1",
		"metadata": map[string]any{"name": "nightly", "namespace": "apps"},
		"status": map[string]any{"captured": map[string]any{
			"kind": "ConfigMapList", "apiVersion": "v1",
			"items": []any{release(map[string]any{"owner": "helm"}, "sh.helm.release.v1.web.v3")},
		}},
	})
	got = do(t, responderSession(t, testResponder(t, false, nil), serveJSON(cr)), "GET", "/apis/example.com/v1/namespaces/apps/backups/nightly")
	wantOK(t, got)
	wantAbsent(t, got, payload)
}

func TestBodyReadErrorHasFixedText(t *testing.T) {
	marker := "trailer-" + randomToken(t)
	s := responderSession(t, testResponder(t, false, nil), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" +
			"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n" + marker + "\r\n\r\n")
		_ = buf.Flush()
	}))
	got := do(t, s, http.MethodGet, "/api/v1/namespaces/default/pods")
	if got.code != http.StatusBadGateway {
		t.Fatalf("code = %d, body = %s", got.code, got.body)
	}
	if strings.Contains(got.body, marker) || !strings.Contains(got.body, errNotJSON.Error()) {
		t.Errorf("body = %s", got.body)
	}
}
