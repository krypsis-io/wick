package detect

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestAllowlist_ExactMatch(t *testing.T) {
	d, _ := New()
	_ = d.SetAllowlist([]AllowlistEntry{
		{Pattern: "admin@acme.com", Reason: "test fixture"},
	})

	findings := d.Detect("Contact admin@acme.com for help")
	for _, f := range findings {
		if f.Value == "admin@acme.com" {
			t.Errorf("allowlisted value should be suppressed, got finding: %+v", f)
		}
	}
}

func TestAllowlist_ExactMatch_CaseInsensitive(t *testing.T) {
	d, _ := New()
	_ = d.SetAllowlist([]AllowlistEntry{
		{Pattern: "Admin@Acme.Com"},
	})

	findings := d.Detect("Contact admin@acme.com for help")
	for _, f := range findings {
		if f.Value == "admin@acme.com" {
			t.Errorf("case-insensitive allowlist should suppress finding: %+v", f)
		}
	}
}

func TestAllowlist_RegexMatch(t *testing.T) {
	d, _ := New()
	_ = d.SetAllowlist([]AllowlistEntry{
		{Pattern: `test@.*\.com`, Regex: true, Reason: "test emails"},
	})

	findings := d.Detect("Email: test@example.com")
	for _, f := range findings {
		if f.RuleID == "email" {
			t.Errorf("regex-allowlisted email should be suppressed: %+v", f)
		}
	}
}

func TestAllowlist_DoesNotSuppressOthers(t *testing.T) {
	d, _ := New()
	_ = d.SetAllowlist([]AllowlistEntry{
		{Pattern: "safe@example.com"},
	})

	findings := d.Detect("safe@example.com and admin@acme.com both appear")
	foundSafe, foundOther := false, false
	for _, f := range findings {
		if f.Value == "safe@example.com" {
			foundSafe = true
		}
		if f.Value == "admin@acme.com" {
			foundOther = true
		}
	}
	if foundSafe {
		t.Error("safe@example.com should be allowlisted and suppressed")
	}
	if !foundOther {
		t.Error("admin@acme.com should still be detected")
	}
}

func TestAllowlist_InvalidRegex(t *testing.T) {
	d, _ := New()
	err := d.SetAllowlist([]AllowlistEntry{
		{Pattern: `[invalid`, Regex: true},
	})
	if err == nil {
		t.Error("expected error for invalid regex in allowlist")
	}
}

func TestAllowlist_Empty(t *testing.T) {
	d, _ := New()
	_ = d.SetAllowlist(nil)

	// Should still detect normally.
	findings := d.Detect("admin@acme.com")
	found := false
	for _, f := range findings {
		if f.RuleID == "email" {
			found = true
		}
	}
	if !found {
		t.Error("empty allowlist should not suppress normal detection")
	}
}

func TestAllowlist_AWSExampleKey(t *testing.T) {
	// Common preset: suppress the AWS documentation example key.
	d, _ := New()
	_ = d.SetAllowlist([]AllowlistEntry{
		{Pattern: "AKIAIOSFODNN7EXAMPLE", Reason: "AWS docs example"},
	})

	findings := d.Detect("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
	for _, f := range findings {
		if f.Value == "AKIAIOSFODNN7EXAMPLE" {
			t.Errorf("AWS example key should be allowlisted: %+v", f)
		}
	}
}

func TestGenericKey_SameLineTextDoesNotSuppress(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatalf("failed to create detector: %v", err)
	}
	var secret, line string
	found := func(input string) bool {
		for _, f := range d.Detect(input) {
			if f.Value == secret {
				return true
			}
		}
		return false
	}
	// A random value can contain a stopword or fall below the entropy floor,
	// so draw until the plain line is detected.
	for range 20 {
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		secret = base64.RawURLEncoding.EncodeToString(b)
		line = `client_secret: "` + secret + `"`
		if found(line) {
			break
		}
	}
	if !found(line) {
		t.Fatalf("baseline line not detected: %q", line)
	}
	for _, extra := range []string{
		` # RUN --mount=type=secret,id=npm`,
		` // import { a } from "b"`,
		` LICENSE = "MIT" LIC_FILES_CHKSUM = "file://x" SRCREV = "abc123"`,
	} {
		if !found(line + extra) {
			t.Errorf("secret not detected with %q on the same line", extra)
		}
	}

	for _, benign := range []string{
		`RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci`,
		`import { createClientSecretProvider } from "@azure/identity"`,
		`SRCREV = "0123456789abcdef0123456789abcdef01234567"`,
	} {
		for _, f := range d.Detect(benign) {
			if f.RuleID == "generic-api-key" {
				t.Errorf("unexpected generic-api-key finding %q in %q", f.Value, benign)
			}
		}
	}
}

func TestCompileAllow_StreamOnlyTargets(t *testing.T) {
	rules, err := LoadSecretRulesFromBytes([]byte(`
[[rules]]
id = "test-token"
regex = '''tok_([a-z0-9]{12})'''
keywords = ["tok_"]
[[rules.allowlists]]
condition = "AND"
paths = ['''\.bb$''']
regexes = ['''.''']
[[rules.allowlists]]
regexTarget = "line"
regexes = ['''ignore-me''']
`))
	if err != nil {
		t.Fatal(err)
	}
	findings := matchSecretRules(rules, "tok_abc123def456 ignore-me", 1)
	if len(findings) != 1 {
		t.Errorf("got %d findings, want 1: %+v", len(findings), findings)
	}
}
