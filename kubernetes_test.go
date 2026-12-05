package wick_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/krypsis-io/wick"
	"gopkg.in/yaml.v3"
)

// fakePEM returns a PEM-shaped private key block with a random body, plus the
// body lines, so tests never carry a real or fixed key.
func fakePEM(t *testing.T) (string, []string) {
	t.Helper()
	body := make([]string, 5)
	for i := range body {
		body[i] = randAlnum(t, 64)
	}
	pem := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Join(body, "\n") + "\n-----END RSA PRIVATE KEY-----"
	return pem, body
}

// TestKubernetesArtifacts covers secrets in kubectl output: a private key
// stored as a value in pod YAML / JSON (including the escaped JSON in
// kubectl's last-applied-configuration annotation), and column-aligned env
// values in `kubectl describe`. Diagnostic context such as the database host
// must survive.
func TestKubernetesArtifacts(t *testing.T) {
	pem, body := fakePEM(t)
	apiKey := randAlnum(t, 32)
	dbPass := randAlnum(t, 20)
	const diag = "postgres.payments.svc.cluster.local"

	env := []map[string]string{
		{"name": "TLS_PRIVATE_KEY", "value": pem},
		{"name": "DB_HOST", "value": diag},
	}
	podJSON, err := json.MarshalIndent(map[string]any{
		"kind": "Pod",
		"spec": map[string]any{"containers": []any{map[string]any{"name": "ledger-api", "env": env}}},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	annotated, err := json.MarshalIndent(map[string]any{
		"kind": "Deployment",
		"metadata": map[string]any{"annotations": map[string]string{
			"kubectl.kubernetes.io/last-applied-configuration": string(podJSON),
		}},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	indented := "        " + strings.ReplaceAll(pem, "\n", "\n        ")
	podYAML := "kind: Pod\nspec:\n  containers:\n  - name: ledger-api\n    env:\n" +
		"    - name: TLS_PRIVATE_KEY\n      value: |\n" + indented + "\n" +
		"    - name: DB_HOST\n      value: " + diag + "\n"
	describe := "Containers:\n  ledger-api:\n    Image:  busybox:1.36.1\n    Environment:\n" +
		"      GENERIC_API_KEY:       " + apiKey + "\n" +
		"      DB_PASSWORD:           " + dbPass + "\n" +
		"      DB_HOST:               " + diag + "\n" +
		// Real describe output is not valid YAML (event messages contain
		// ": " inside plain scalars), so wick processes it as plain text.
		"Events:\n  Type     Reason   Age  From     Message\n" +
		"  Warning  BackOff  1m   kubelet  Back-off restarting failed container ledger-api: exit code 1\n"

	dsn := "postgres://ledger:" + dbPass + "@" + diag + ":5432/ledger"
	appLog := "2026-10-18T04:10:01.123Z ledger-api config: log_level=debug\n" +
		"2026-10-18T04:10:03.500Z ledger-api ERROR dial " + dsn + ": ECONNREFUSED\n"
	jsonLog := `{"level":"error","msg":"db connect failed","dsn":"` + dsn + `"}` + "\n" +
		`{"level":"info","msg":"retrying"}` + "\n"

	cases := []struct {
		name    string
		input   string
		secrets []string
	}{
		{"pod json env value", string(podJSON), body},
		{"url credentials in a timestamped log", appLog, []string{dbPass}},
		{"url credentials in json lines", jsonLog, []string{dbPass}},
		{"last-applied-configuration annotation", string(annotated), body},
		{"pod yaml block scalar", podYAML, body},
		{"kubectl describe aligned env", describe, []string{apiKey, dbPass}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, _, err := wick.Redact(c.input)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range c.secrets {
				if strings.Contains(out, s) {
					t.Errorf("secret leaked:\n%s", out)
					break
				}
			}
			if !strings.Contains(out, diag) {
				t.Errorf("diagnostic host %q was redacted:\n%s", diag, out)
			}
		})
	}
}

// TestKubernetesSecretPayload checks that every value in a Secret's data and
// stringData is redacted, whatever its key name or encoding, including the
// copy kubectl keeps in the last-applied-configuration annotation, while the
// rest of the object and other kinds' data stay readable.
func TestKubernetesSecretPayload(t *testing.T) {
	dsn := "postgres://ledger:" + randAlnum(t, 16) + "@db:5432/ledger"
	encoded := base64.StdEncoding.EncodeToString([]byte(dsn))
	pin := "482913"
	auth := randAlnum(t, 24)
	// The & is written as \u0026 in kubectl's JSON, the < and > likewise.
	config := `{"auth":"` + auth + `","dsn":"db?sslmode=require&x=<1>"}`
	secrets := []string{encoded, pin, auth}

	secretJSON, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": "ledger-creds"},
		"data":       map[string]string{"DATABASE_URL": encoded},
		"stringData": map[string]string{"config.json": config},
	})
	if err != nil {
		t.Fatal(err)
	}
	secretYAML := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: ledger-creds\n" +
		"data:\n  DATABASE_URL: " + encoded + "\nstringData:\n  PIN: " + pin + "\n  config.json: '" + config + "'\n"
	appliedYAML := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: ledger-creds\n  annotations:\n" +
		"    kubectl.kubernetes.io/last-applied-configuration: |\n      " + string(secretJSON) + "\n" +
		"data:\n  DATABASE_URL: " + encoded + "\n"
	list := `{"apiVersion":"v1","kind":"List","items":[` + string(secretJSON) + `]}`
	aliased := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: ledger-creds\n  labels:\n    pin: &pin " + pin + "\n" +
		"creds: &creds\n  DATABASE_URL: " + encoded + "\n  config.json: '" + config + "'\n" +
		"data: *creds\nstringData:\n  PIN: *pin\n"

	for _, c := range []struct{ name, input string }{
		{"secret json", string(secretJSON)},
		{"secret yaml", secretYAML},
		{"last-applied-configuration", appliedYAML},
		{"list of secrets", list},
		{"values given as yaml aliases", aliased},
		{"secret after a document with a spaced key", "display name: Alice\n---\n" + secretYAML},
		{"kind given as a yaml alias", "apiVersion: v1\nmetadata:\n  name: ledger-creds\n  labels:\n    type: &k Secret\nkind: *k\n" +
			"data:\n  DATABASE_URL: " + encoded + "\nstringData:\n  PIN: " + pin + "\n  config.json: '" + config + "'\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, _, err := wick.Redact(c.input)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range secrets {
				if strings.Contains(out, s) {
					t.Errorf("secret value %q leaked:\n%s", s, out)
				}
			}
			for _, keep := range []string{"ledger-creds", "DATABASE_URL", "config.json"} {
				if !strings.Contains(out, keep) {
					t.Errorf("%q was redacted:\n%s", keep, out)
				}
			}
		})
	}

	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ledger\ndata:\n  LOG_LEVEL: debug\n  REGION: " + encoded[:12] + "\n"
	out, _, err := wick.Redact(configMap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, encoded[:12]) {
		t.Errorf("ConfigMap data was redacted:\n%s", out)
	}
}

// TestKubernetesSecretLastAppliedEscapes checks that a Secret value in the
// last-applied-configuration annotation is redacted however the annotation's
// JSON spells it, in a YAML and in a JSON document.
func TestKubernetesSecretLastAppliedEscapes(t *testing.T) {
	r := func() string { return randAlnum(t, 12) }
	// Each entry is a value as the annotation writes it and the value it
	// decodes to. Neither may appear in the output.
	values := []struct{ key, written, decoded string }{}
	add := func(key, written, decoded string) {
		values = append(values, struct{ key, written, decoded string }{key, written, decoded})
	}
	a, b, c, d, e, f, g := r(), r(), r(), r(), r(), r(), r()
	add("solidus", a+`\/x`, a+"/x")
	add("non-ascii", b+`\u00e9x`, b+"éx")
	add("ascii", c+`\u0041x`, c+"Ax")
	add("html-upper", d+`\u003Cx\u003E\u0026`, d+"<x>&")
	add("html-lower", e+`\u003cx\u003e\u0026`, e+"<x>&")
	add("html-plain", f+`<x>&`, f+"<x>&")
	add("quote-newline", g+`\"x\ny\\z`, g+"\"x\ny\\z")

	var data []string
	for _, v := range values {
		data = append(data, `"`+v.key+`":"`+v.written+`"`)
	}
	annotation := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"ledger-creds"},"stringData":{` + strings.Join(data, ",") + `}}`

	asYAML := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: ledger-creds\n  annotations:\n" +
		"    kubectl.kubernetes.io/last-applied-configuration: |\n      " + annotation + "\n"
	asJSON, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{"name": "ledger-creds", "annotations": map[string]string{
			"kubectl.kubernetes.io/last-applied-configuration": annotation + "\n",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, input string
		annotation  func(t *testing.T, out string) string
	}{
		{"yaml", asYAML, func(t *testing.T, out string) string {
			var doc struct {
				Metadata struct{ Annotations map[string]string }
			}
			if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("output does not parse: %v\n%s", err, out)
			}
			return doc.Metadata.Annotations["kubectl.kubernetes.io/last-applied-configuration"]
		}},
		{"json", string(asJSON), func(t *testing.T, out string) string {
			var doc struct {
				Metadata struct{ Annotations map[string]string }
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("output does not parse: %v\n%s", err, out)
			}
			return doc.Metadata.Annotations["kubectl.kubernetes.io/last-applied-configuration"]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := wick.Redact(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			ann := tc.annotation(t, out)
			var applied struct {
				Kind       string
				Metadata   struct{ Name string }
				StringData map[string]string
			}
			if err := json.Unmarshal([]byte(ann), &applied); err != nil {
				t.Fatalf("annotation does not parse: %v\n%s", err, ann)
			}
			if applied.Kind != "Secret" || applied.Metadata.Name != "ledger-creds" {
				t.Errorf("annotation lost its kind or name:\n%s", ann)
			}
			for _, v := range values {
				got, ok := applied.StringData[v.key]
				if !ok {
					t.Errorf("key %q is missing:\n%s", v.key, ann)
				}
				if got == v.decoded {
					t.Errorf("value of %q was not redacted:\n%s", v.key, ann)
				}
				// The random prefix is in every spelling of the value.
				if prefix := v.decoded[:12]; strings.Contains(out, prefix) {
					t.Errorf("value of %q leaked:\n%s", v.key, out)
				}
			}
		})
	}
}

// TestLastAppliedOnOtherKindsIsNotRewritten checks that the annotation of an
// object that is not a Secret keeps its text, including a data map.
func TestLastAppliedOnOtherKindsIsNotRewritten(t *testing.T) {
	for _, kind := range []string{"ConfigMap", "Pod", "Deployment"} {
		t.Run(kind, func(t *testing.T) {
			annotation := `{ "kind":"` + kind + `",  "data":{"REGION":"eu\u002Dwest\/1","NOTE":"a\u0026b"} }`
			input := "apiVersion: v1\nkind: " + kind + "\nmetadata:\n  name: ledger\n  annotations:\n" +
				"    kubectl.kubernetes.io/last-applied-configuration: |\n      " + annotation + "\n"
			out, _, err := wick.Redact(input)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, annotation) {
				t.Errorf("annotation changed:\n%s", out)
			}
		})
	}
}
