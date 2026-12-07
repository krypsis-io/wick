package format

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/krypsis-io/wick/redact"
)

// randomFrom returns n characters from alphabet, generated at run time, with
// enough entropy for the entropy-gated rules.
func randomFrom(t *testing.T, alphabet string, n int) string {
	t.Helper()
	for {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		for i := range b {
			b[i] = alphabet[int(b[i])%len(alphabet)]
		}
		if entropy(string(b)) >= 3.5 {
			return string(b)
		}
	}
}

func entropy(s string) float64 {
	counts := map[rune]float64{}
	for _, r := range s {
		counts[r]++
	}
	var h float64
	for _, c := range counts {
		p := c / float64(len(s))
		h -= p * math.Log2(p)
	}
	return h
}

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randomAWSKeyID(t *testing.T) string {
	return "AKIA" + randomFrom(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
}

// randomPassword is a value that the detector finds only with a
// secret-named key as context.
func randomPassword(t *testing.T) string {
	return randomFrom(t, alnum, 24)
}

func wantRedacted(t *testing.T, out string, n int, secrets ...string) {
	t.Helper()
	if n == 0 {
		t.Errorf("no findings; output:\n%s", out)
	}
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("output contains a secret:\n%s", out)
		}
	}
}

func TestProcess_EnvKeySideFinding(t *testing.T) {
	d := newDetector(t)
	password := randomPassword(t)
	url := "postgres://app:" + password + "@db.example.com:5432/app?sslmode=require"
	if Detect(url) == FormatEnv {
		t.Errorf("Detect(url) = env")
	}
	out, findings := Process(url, d, redact.Redacted)
	wantRedacted(t, out, len(findings), password)

	token := randomAWSKeyID(t)
	for _, in := range []string{token + "=x", token + "=" + token} {
		out, findings := ProcessEnv(in, d, redact.Redacted)
		wantRedacted(t, out, len(findings), token)
	}

	// A line whose finding is inside the value keeps the key as it is.
	in := "AWS_ACCESS_KEY_ID=" + token
	out, _ = Process(in, d, redact.Redacted)
	if out != "AWS_ACCESS_KEY_ID=[REDACTED]" {
		t.Errorf("Process(%q) = %q", "AWS_ACCESS_KEY_ID=<generated>", out)
	}
}

func TestProcess_ArrayUnderSecretKey(t *testing.T) {
	d := newDetector(t)
	password := randomPassword(t)
	keyed, _ := Process(`{"password":"`+password+`"}`, d, redact.Redacted)
	if strings.Contains(keyed, password) {
		t.Fatalf("the value is not redacted as a keyed string: %s", keyed)
	}

	for _, tt := range []struct{ name, in string }{
		{"json array", `{"password":["` + password + `"]}`},
		{"json nested array", `{"password":[["` + password + `"]]}`},
		{"yaml sequence", "name: app\npassword:\n  - " + password + "\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, findings := Process(tt.in, d, redact.Redacted)
			wantRedacted(t, out, len(findings), password)
		})
	}
}

func TestProcess_JSONValueStream(t *testing.T) {
	d := newDetector(t)
	v1 := base64.StdEncoding.EncodeToString([]byte(randomPassword(t)))
	v2 := base64.StdEncoding.EncodeToString([]byte(randomPassword(t)))
	secret := func(v string) string {
		return "{\n  \"kind\": \"Secret\",\n  \"metadata\": {\n    \"name\": \"a\"\n  },\n  \"data\": {\n    \"app.conf\": \"" + v + "\"\n  }\n}"
	}
	for _, tt := range []struct{ name, in string }{
		{"pretty", secret(v1) + "\n" + secret(v2) + "\n"},
		{"minified", `{"kind":"Secret","data":{"app.conf":"` + v1 + `"}}` + "\n" + `{"kind":"Secret","data":{"app.conf":"` + v2 + `"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if f := Detect(tt.in); f != FormatJSON {
				t.Errorf("Detect = %d, want JSON", f)
			}
			out, findings := Process(tt.in, d, redact.Redacted)
			wantRedacted(t, out, len(findings), v1, v2)
			dec := json.NewDecoder(strings.NewReader(out))
			n := 0
			for dec.More() {
				var v map[string]any
				if err := dec.Decode(&v); err != nil {
					t.Fatalf("output is not a JSON value stream: %v\n%s", err, out)
				}
				n++
			}
			if n != 2 {
				t.Errorf("output has %d values, want 2:\n%s", n, out)
			}
		})
	}
}

func TestProcessStrict_SecretFollowedByText(t *testing.T) {
	d := newDetector(t)
	v := base64.StdEncoding.EncodeToString([]byte(randomPassword(t)))
	for _, in := range []string{
		"{\n  \"kind\": \"Secret\",\n  \"data\": {\n    \"app.conf\": \"" + v + "\"\n  }\n}\ndone\n",
		`{"kind":"Secret","data":{"app.conf":"` + v + `"}} done`,
		"\"kind\": Secret\ndata:\n  app.conf: " + v + "\nbroken: [\n",
		"'kind': Secret\ndata:\n  app.conf: " + v + "\nbroken: [\n",
		"kind: Secret # comment\ndata:\n  app.conf: " + v + "\nbroken: [\n",
		"{'kind': Secret, data: {app.conf: " + v + "}} [",
	} {
		out, findings, err := ProcessStrict(in, d, redact.Redacted)
		if !errors.Is(err, ErrUnparsedSecret) || out != RedactionFailed || findings != nil {
			t.Errorf("ProcessStrict = %q, %d findings, %v; want the failure text and ErrUnparsedSecret", out, len(findings), err)
		}
		if out, _ := Process(in, d, redact.Redacted); out != RedactionFailed {
			t.Errorf("Process = %q, want %q", out, RedactionFailed)
		}
	}

	// A Secret in YAML flow style on one line is parsed and masked.
	in := "{kind: Secret, data: {app.conf: " + v + "}}"
	out, findings, err := ProcessStrict(in, d, redact.Redacted)
	if err != nil {
		t.Fatal(err)
	}
	wantRedacted(t, out, len(findings), v)
}

func TestProcessJSON_KeyScanned(t *testing.T) {
	d := newDetector(t)
	k1, k2 := randomAWSKeyID(t), randomAWSKeyID(t)
	in := `{"` + k1 + `":"one","nested":{"` + k2 + `":"two"}}`
	out, findings := Process(in, d, redact.Redacted)
	wantRedacted(t, out, len(findings), k1, k2)
	if !strings.Contains(out, `"nested"`) {
		t.Errorf("a key with no secret changed: %s", out)
	}

	out, _ = Process(`{"`+k1+`":"one","`+k2+`":"two"}`, d, redact.Redacted)
	var m map[string]string
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 2 || m["[REDACTED]"] == "" || m["[REDACTED] (2)"] == "" {
		t.Errorf("two redacted keys did not stay two keys: %s", out)
	}
}

func TestProcessYAML_TaggedScalars(t *testing.T) {
	d := newDetector(t)
	password := randomPassword(t)
	token := randomAWSKeyID(t)
	in := "a: b\n" +
		"url: !Sub \"postgres://admin:" + password + "@db.example.com/app\"\n" +
		"id: !Ref " + token + "\n" +
		"list:\n  - !GetAtt " + token + "\n" +
		"port: !!int 5432\n"
	out, findings := Process(in, d, redact.Redacted)
	wantRedacted(t, out, len(findings), password, token)
	for _, want := range []string{"!Sub", "!Ref", "!GetAtt", "port: !!int 5432"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lost %q:\n%s", want, out)
		}
	}
}

func TestHasSecretMarker_Escaped(t *testing.T) {
	input := `{"\u006bind":"Se\u0063ret","data":{"app.conf":"b3BhcXVl"}} done`
	if !hasSecretMarker(input) {
		t.Errorf("no marker found in %q", input)
	}
}
