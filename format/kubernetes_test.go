package format

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

func TestRedactLastApplied_EscapedValues(t *testing.T) {
	d := newDetector(t)
	// Each value uses a spelling that Go's encoder does not write: an
	// escaped solidus, \u escapes for non-ASCII and ASCII characters, and
	// uppercase hex for the HTML characters.
	input := ` {"apiVersion":"v1","data":{"a":"zqxj\/plainéone","b":"wvky<upper>two&",` +
		`"c":"helloAworld","d":"q\"uote\nline\\slash","e":"x&<y>","n":7},` +
		`"kind":"Secret","metadata":{"name":"creds","labels":{"note":"a&b"}},` +
		`"stringData":{"f":"plain-text"}}` + "\n"
	want := ` {"apiVersion":"v1","data":{"a":"[REDACTED]","b":"[REDACTED]","c":"[REDACTED]","d":"[REDACTED]","e":"[REDACTED]","n":7},` +
		`"kind":"Secret","metadata":{"labels":{"note":"a&b"},"name":"creds"},` +
		`"stringData":{"f":"[REDACTED]"}}` + "\n"

	var findings []detect.Finding
	got, changed := redactLastApplied(input, d, redact.Redacted, &findings)
	if !changed {
		t.Fatal("changed = false, want true")
	}
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if len(findings) != 6 {
		t.Errorf("got %d findings, want 6", len(findings))
	}
	for _, f := range findings {
		if f.RuleID != detect.KubernetesSecretRuleID {
			t.Errorf("finding has rule %q, want %q", f.RuleID, detect.KubernetesSecretRuleID)
		}
	}
}

// A token's original must be JSON string content, so that it can be put back
// between the quotes of the annotation's JSON.
func TestRedactLastApplied_TokenOriginalIsJSONStringContent(t *testing.T) {
	d := newDetector(t)
	input := `{"kind":"Secret","stringData":{"k":"q\"uote\nline&\/"}}`
	tok := redact.NewTokenizeReplacer()
	var findings []detect.Finding
	got, changed := redactLastApplied(input, d, tok, &findings)
	if !changed {
		t.Fatal("changed = false, want true")
	}
	entries := tok.Entries()
	if len(entries) != 1 {
		t.Fatalf("got %d token entries, want 1", len(entries))
	}
	for token, e := range entries {
		if want := `q\"uote\nline&/`; e.Original != want {
			t.Errorf("original = %q, want %q", e.Original, want)
		}
		if want := `{"kind":"Secret","stringData":{"k":"` + token + `"}}`; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestRedactLastApplied_CustomReplacementIsNotEscaped(t *testing.T) {
	d := newDetector(t)
	var findings []detect.Finding
	got, _ := redactLastApplied(`{"kind":"Secret","data":{"k":"dmFsdWU="}}`, d, redact.Custom("<hidden>"), &findings)
	if want := `{"data":{"k":"<hidden>"},"kind":"Secret"}`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRedactLastApplied_Unchanged(t *testing.T) {
	d := newDetector(t)
	payload := `"data" : { "a":"zqxj\/plainéone", "b":"x<y>" },  "stringData":{"c":"helloAworld"}`
	cases := []struct{ name, input string }{
		{"pod", `{ "kind":"Pod", ` + payload + ` }` + "\n"},
		{"config map", `{"kind":"ConfigMap",` + payload + `}`},
		{"deployment", "{\n  \"kind\": \"Deployment\",\n  " + payload + "\n}\n"},
		{"no kind", `{` + payload + `}`},
		{"kind is not a string", `{"kind":["Secret"],` + payload + `}`},
		{"invalid json", `{"kind":"Secret",` + payload},
		{"json array", `[{"kind":"Secret",` + payload + `}]`},
		{"json string", `"Secret"`},
		{"json null", `null`},
		{"two json values", `{"kind":"Secret",` + payload + `} {}`},
		{"empty", ``},
		{"secret without values", `{ "kind":"Secret", "metadata":{"name":"a&b"} }`},
		{"secret with empty values", `{ "kind":"Secret", "data":{"a":""}, "stringData":{} }`},
		{"secret with redacted values", `{ "kind":"Secret", "data":{"a":"[REDACTED]","b":"[KUBERNETES-SECRET-1]"}, "note":"a&b" }`},
		{"secret with values that are not strings", `{ "kind":"Secret", "data":{"a":1,"b":null,"c":{"d":"e"}}, "stringData":"text" }`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var findings []detect.Finding
			got, changed := redactLastApplied(c.input, d, redact.Redacted, &findings)
			if changed {
				t.Error("changed = true, want false")
			}
			if got != c.input {
				t.Errorf("got  %q\nwant %q", got, c.input)
			}
			if len(findings) != 0 {
				t.Errorf("got %d findings, want 0", len(findings))
			}
		})
	}
}

func TestRedactLastApplied_KeepsNumbers(t *testing.T) {
	d := newDetector(t)
	var findings []detect.Finding
	got, _ := redactLastApplied(`{"kind":"Secret","data":{"k":"dmFsdWU="},"metadata":{"generation":12345678901234567890,"ratio":1.50}}`, d, redact.Redacted, &findings)
	for _, n := range []string{"12345678901234567890", "1.50"} {
		if !strings.Contains(got, n) {
			t.Errorf("number %s changed: %s", n, got)
		}
	}
}

func TestProcess_SecretListItemsWithoutKind(t *testing.T) {
	d := newDetector(t)
	v := base64.StdEncoding.EncodeToString([]byte(randomPassword(t)))
	for _, tt := range []struct{ name, in string }{
		{"json", `{"kind":"SecretList","items":[{"metadata":{"name":"a"},"data":{"app.conf":"` + v + `"}}]}`},
		{"yaml", "kind: SecretList\nitems:\n  - metadata:\n      name: a\n    data:\n      app.conf: " + v + "\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, findings := Process(tt.in, d, redact.Redacted)
			wantRedacted(t, out, len(findings), v)
		})
	}
}

func TestProcess_SecretListFixture(t *testing.T) {
	raw, err := os.ReadFile("../internal/agentproxy/testdata/secret_list.json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Items []struct {
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	out, _ := Process(string(raw), newDetector(t), redact.Redacted)
	for _, item := range list.Items {
		for _, v := range item.Data {
			if v != "" && strings.Contains(out, `"`+v+`"`) {
				t.Errorf("a data value is not masked:\n%s", out)
			}
		}
	}
}
