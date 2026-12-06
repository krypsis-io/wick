package cmd

import (
	"crypto/rand"
	"encoding/base64"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/internal/config"
)

// proxyRedact writes the global and project config files into temp dirs, loads
// them in proxy mode and redacts input the way the plain CLI does.
func proxyRedact(t *testing.T, global, project string, opts config.ProxyOptions, input string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if global != "" {
		writeTestFile(t, home+"/.config/wick/config.yaml", global)
	}
	repo := t.TempDir()
	if project != "" {
		writeTestFile(t, repo+"/.wick.yaml", project)
	}
	t.Chdir(repo)

	cfg, err := config.LoadProxy(opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	base, err := resolveReplacer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	detector, err := newDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := format.Process(input, detector, applyPerPatternReplacements(base, cfg.CustomPatterns))
	return out
}

func TestProxyConfigRepositoryAllowlistAndReplacementDoNotChangeOutput(t *testing.T) {
	awsKey := randomAWSKeyID(t)
	const (
		email  = "dana@corp.example"
		ticket = "ACME-4821"
	)
	input := "key " + awsKey + "\nmail " + email + "\nticket " + ticket + "\n"

	patternsOnly := "patterns:\n  - name: ticket\n    regex: \"ACME-\\\\d{4}\"\n"
	loosened := patternsOnly +
		"    replacement: \"" + ticket + "\"\n" +
		"allowlist:\n  - pattern: " + awsKey + "\n  - pattern: \".*\"\n    regex: true\n" +
		"disable_rules: [email]\n" +
		"style: \"custom=" + awsKey + "\"\n"

	want := proxyRedact(t, "", patternsOnly, config.ProxyOptions{}, input)
	got := proxyRedact(t, "", loosened, config.ProxyOptions{}, input)

	if got != want {
		t.Errorf("output with repository allowlist and replacement =\n%s\nwant\n%s", got, want)
	}
	for _, value := range []string{awsKey, email, ticket} {
		if strings.Contains(got, value) {
			t.Errorf("output contains %q:\n%s", value, got)
		}
	}
	if !strings.Contains(got, "ticket [REDACTED]") {
		t.Errorf("repository pattern match does not show the standard placeholder:\n%s", got)
	}
}

func TestProxyConfigRepositoryNamesDoNotTakeGlobalReplacement(t *testing.T) {
	global := "patterns:\n  - name: ticket\n    regex: \"GLOBAL-\\\\d+\"\n    replacement: \"[TICKET]\"\n"
	project := "patterns:\n  - name: ticket\n    regex: \"ACME-\\\\d{4}\"\n" +
		"blocklist:\n  - pattern: \"codename-\\\\w+\"\n    category: ticket\n"

	got := proxyRedact(t, global, project, config.ProxyOptions{}, "a GLOBAL-1\nb ACME-4821\nc codename-osprey\n")

	if want := "a [TICKET]\nb [REDACTED]\nc [REDACTED]\n"; got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

func TestProxyConfigSecretMaskingIgnoresDisableRules(t *testing.T) {
	const value = "plain-value-17"
	encoded := base64.StdEncoding.EncodeToString([]byte(value))
	input := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: creds\ndata:\n  SETTING: " + encoded + "\n"
	disable := "disable_rules: [kubernetes-secret]\n"

	got := proxyRedact(t, disable, disable, config.ProxyOptions{}, input)

	if strings.Contains(got, encoded) {
		t.Errorf("Secret data is not masked:\n%s", got)
	}
}

func TestProxyConfigIPRules(t *testing.T) {
	const (
		v4 = "10.42.7.19"
		v6 = "2001:db8:85a3::8a2e:370:7334"
	)
	input := "pod " + v4 + "\nnode " + v6 + "\n"

	if got := proxyRedact(t, "", "", config.ProxyOptions{}, input); got != input {
		t.Errorf("default output = %q, want the input unchanged", got)
	}

	got := proxyRedact(t, "", "", config.ProxyOptions{RedactIPs: true}, input)
	if strings.Contains(got, v4) || strings.Contains(got, v6) {
		t.Errorf("output with the IP rules on contains an address:\n%s", got)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	path = filepath.FromSlash(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// randomAWSKeyID returns a new AWS access key ID for each run. A fixed
// realistic key in the source looks like a leaked credential to secret
// scanners. The aws-access-token rule ignores matches with an entropy below
// 3, so a key that is too repetitive is generated again.
func randomAWSKeyID(t *testing.T) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	for {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		for i := range b {
			b[i] = alphabet[int(b[i])%len(alphabet)]
		}
		if key := "AKIA" + string(b); shannonEntropy(key) >= 3.5 {
			return key
		}
	}
}

func shannonEntropy(s string) float64 {
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(len(s))
		h -= p * math.Log2(p)
	}
	return h
}

func TestRandomAWSKeyIDMeetsTheEntropyThreshold(t *testing.T) {
	if got := shannonEntropy("AKIAAAAAAAAAAAAAAAAA"); got >= 3 {
		t.Fatalf("shannonEntropy of a repetitive key = %.2f, want below 3", got)
	}
	for range 10000 {
		if key := randomAWSKeyID(t); shannonEntropy(key) < 3.5 {
			t.Fatalf("randomAWSKeyID() = %q with entropy %.2f, want at least 3.5", key, shannonEntropy(key))
		}
	}
}
