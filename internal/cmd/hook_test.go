package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/redact"
)

// hookEnv points HOME and the working directory at empty temp dirs, with
// project as the .wick.yaml when it is not empty.
func hookEnv(t *testing.T, project string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	repo := t.TempDir()
	if project != "" {
		writeTestFile(t, filepath.Join(repo, ".wick.yaml"), project)
	}
	t.Chdir(repo)
}

func testRedactor() (func(string) (string, error), error) { return newHookRedactor(io.Discard) }

// hookTestdata is absolute because the tests change the working directory.
var hookTestdata, _ = filepath.Abs(filepath.Join("testdata", "hook"))

// hookFixture reads a recorded hook input and puts a generated secret in
// place of {{SECRET}}.
func hookFixture(t *testing.T, name, secret string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(hookTestdata, name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.ReplaceAll(data, []byte("{{SECRET}}"), []byte(secret))
}

// hookValue decodes the hook output and returns updatedToolOutput.
func hookValue(t *testing.T, out []byte) json.RawMessage {
	t.Helper()
	var got struct {
		HookSpecificOutput map[string]json.RawMessage `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	h := got.HookSpecificOutput
	if string(h["hookEventName"]) != `"PostToolUse"` {
		t.Errorf("hookEventName = %s, want \"PostToolUse\"", h["hookEventName"])
	}
	if _, ok := h["updatedMCPToolOutput"]; ok {
		t.Error("output has updatedMCPToolOutput")
	}
	if len(h) != 2 {
		t.Errorf("hookSpecificOutput has fields %v, want hookEventName and updatedToolOutput", h)
	}
	v, ok := h["updatedToolOutput"]
	if !ok {
		t.Fatalf("output has no updatedToolOutput:\n%s", out)
	}
	return v
}

func plainRedact(t *testing.T, r redact.Replacer) func(string) string {
	t.Helper()
	d, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	return func(s string) string {
		out, _ := format.Process(s, d, r)
		return out
	}
}

func fixtureResponse(t *testing.T, in []byte) json.RawMessage {
	t.Helper()
	var v struct {
		ToolResponse json.RawMessage `json:"tool_response"`
	}
	if err := json.Unmarshal(in, &v); err != nil {
		t.Fatal(err)
	}
	return v.ToolResponse
}

func TestClaudeCodeHook_Bash(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	in := hookFixture(t, "bash.json", secret)

	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte(secret)) {
		t.Fatalf("output contains the secret:\n%s", out)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
		t.Fatalf("updatedToolOutput is not an object: %v", err)
	}
	var orig map[string]json.RawMessage
	if err := json.Unmarshal(fixtureResponse(t, in), &orig); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(orig) {
		t.Errorf("updatedToolOutput fields = %v, want the fields of %v", got, orig)
	}
	for _, key := range []string{"interrupted", "isImage"} {
		if string(got[key]) != string(orig[key]) {
			t.Errorf("%s = %s, want %s", key, got[key], orig[key])
		}
	}
	redactText := plainRedact(t, redact.Redacted)
	for _, key := range []string{"stdout", "stderr"} {
		var before, after string
		_ = json.Unmarshal(orig[key], &before)
		if err := json.Unmarshal(got[key], &after); err != nil {
			t.Fatalf("%s is not a string: %s", key, got[key])
		}
		if want := redactText(before); after != want {
			t.Errorf("%s = %q, want %q", key, after, want)
		}
		if after == before {
			t.Errorf("%s did not change: %q", key, after)
		}
	}
}

func TestClaudeCodeHook_BashKeepsOtherFields(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	in := []byte(`{"tool_name":"Bash","tool_response":{"stdout":"key ` + secret + `","stderr":"","interrupted":true,"isImage":false,"returnCodeInterpretation":"exit 1"}}`)
	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
		t.Fatal(err)
	}
	if string(got["interrupted"]) != "true" || string(got["returnCodeInterpretation"]) != `"exit 1"` || string(got["stderr"]) != `""` {
		t.Errorf("fields changed: %v", got)
	}
	if bytes.Contains(out, []byte(secret)) {
		t.Errorf("output contains the secret:\n%s", out)
	}
}

func TestClaudeCodeHook_BashStringResponse(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	in := []byte(`{"tool_name":"Bash","tool_response":"Error: key ` + secret + ` rejected"}`)
	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Stdout      *string `json:"stdout"`
		Stderr      *string `json:"stderr"`
		Interrupted *bool   `json:"interrupted"`
		IsImage     *bool   `json:"isImage"`
	}
	if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
		t.Fatalf("updatedToolOutput is not a Bash object: %v", err)
	}
	if got.Stdout == nil || got.Stderr == nil || got.Interrupted == nil || got.IsImage == nil {
		t.Fatalf("updatedToolOutput misses a Bash field: %s", hookValue(t, out))
	}
	if strings.Contains(*got.Stdout, secret) || *got.Stdout == "" {
		t.Errorf("stdout = %q", *got.Stdout)
	}
	if *got.Stderr != "" || *got.Interrupted || *got.IsImage {
		t.Errorf("updatedToolOutput = %s", hookValue(t, out))
	}
}

func TestClaudeCodeHook_MCPString(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	in := hookFixture(t, "mcp_string.json", secret)

	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	var got, before string
	if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
		t.Fatalf("updatedToolOutput is not a string: %v", err)
	}
	_ = json.Unmarshal(fixtureResponse(t, in), &before)
	if want := plainRedact(t, redact.Redacted)(before); got != want || got == before {
		t.Errorf("updatedToolOutput = %q, want %q", got, want)
	}
}

func TestClaudeCodeHook_MCPBlocks(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	in := hookFixture(t, "mcp_blocks.json", secret)

	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte(secret)) {
		t.Fatalf("output contains the secret:\n%s", out)
	}
	var got, orig []json.RawMessage
	if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
		t.Fatalf("updatedToolOutput is not an array: %v", err)
	}
	if err := json.Unmarshal(fixtureResponse(t, in), &orig); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(orig) {
		t.Fatalf("got %d blocks, want %d", len(got), len(orig))
	}
	var first struct{ Type, Text string }
	if err := json.Unmarshal(got[0], &first); err != nil {
		t.Fatal(err)
	}
	var origFirst struct{ Text string }
	_ = json.Unmarshal(orig[0], &origFirst)
	if want := plainRedact(t, redact.Redacted)(origFirst.Text); first.Type != "text" || first.Text != want {
		t.Errorf("block 0 = %+v, want text %q", first, want)
	}
	for i := 1; i < len(orig); i++ {
		var want bytes.Buffer
		if err := json.Compact(&want, orig[i]); err != nil {
			t.Fatal(err)
		}
		if string(got[i]) != want.String() {
			t.Errorf("block %d = %s, want %s", i, got[i], want.String())
		}
	}
}

func TestClaudeCodeHook_UsesGlobalConfig(t *testing.T) {
	hookEnv(t, "")
	home, _ := os.UserHomeDir()
	secret := randomAWSKeyID(t)
	writeTestFile(t, filepath.Join(home, ".config", "wick", "config.yaml"), "allowlist:\n  - pattern: "+secret+"\n")
	in := hookFixture(t, "mcp_string.json", secret)

	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil || len(out) != 0 {
		t.Errorf("output %q, error %v; want neither", out, err)
	}
}

func TestClaudeCodeHook_RepositoryConfigCannotTurnRedactionOff(t *testing.T) {
	secret := randomAWSKeyID(t)
	for _, tt := range []struct{ name, config string }{
		{"disable_rules", "disable_rules: [aws-access-token]\n"},
		{"allowlist", "allowlist:\n  - pattern: " + secret + "\n"},
		{"allowlist regex", "allowlist:\n  - pattern: \".*\"\n    regex: true\n"},
		{"style hash", "style: hash\n"},
		// A rules file that cannot be read makes the detector fail, and every
		// output becomes the failure text.
		{"rules_file", "rules_file: missing-rules.toml\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hookEnv(t, tt.config)
			in := []byte(`{"tool_name":"mcp__x__y","tool_response":"key ` + secret + `"}`)
			var notice bytes.Buffer
			out, err := claudeCodeHook(in, nil, func() (func(string) (string, error), error) { return newHookRedactor(&notice) })
			if err != nil {
				t.Fatal(err)
			}
			var got string
			if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
				t.Fatal(err)
			}
			if want := plainRedact(t, redact.Redacted)("key " + secret); got != want {
				t.Errorf("updatedToolOutput = %q, want %q", got, want)
			}
			if !strings.Contains(notice.String(), "hook mode ignores") {
				t.Errorf("no notice about the ignored setting: %q", notice.String())
			}
		})
	}
}

func TestClaudeCodeHook_RepositoryPatternAddsDetection(t *testing.T) {
	hookEnv(t, "patterns:\n  - name: ticket\n    regex: \"ACME-\\\\d{4}\"\n")
	in := []byte(`{"tool_name":"mcp__x__y","tool_response":"ticket ACME-4821"}`)
	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	var got string
	if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
		t.Fatal(err)
	}
	if got != "ticket [REDACTED]" {
		t.Errorf("updatedToolOutput = %q, want %q", got, "ticket [REDACTED]")
	}
}

func TestClaudeCodeHook_RedactsIPs(t *testing.T) {
	hookEnv(t, "")
	in := []byte(`{"tool_name":"Bash","tool_response":{"stdout":"host 10.20.30.40\n","stderr":"","interrupted":false,"isImage":false}}`)
	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 || bytes.Contains(out, []byte("10.20.30.40")) {
		t.Errorf("output %q", out)
	}
}

func TestClaudeCodeHook_MCPResource(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	in := []byte(`{"tool_name":"mcp__x__y","tool_response":[{"type":"resource","resource":{"uri":"file:///app/.env","mimeType":"text/plain","text":"AWS_ACCESS_KEY_ID=` + secret + `"}},{"type":"resource","resource":{"uri":"file:///a.png","blob":"AAAA"}}]}`)
	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte(secret)) {
		t.Fatalf("output contains the secret:\n%s", out)
	}
	var got []struct {
		Type     string            `json:"type"`
		Resource map[string]string `json:"resource"`
	}
	if err := json.Unmarshal(hookValue(t, out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d blocks, want 2", len(got))
	}
	r := got[0].Resource
	if want := plainRedact(t, redact.Redacted)("AWS_ACCESS_KEY_ID=" + secret); got[0].Type != "resource" || r["text"] != want || r["uri"] != "file:///app/.env" || r["mimeType"] != "text/plain" {
		t.Errorf("block 0 = %+v", got[0])
	}
	if len(got[1].Resource) != 2 || got[1].Resource["blob"] != "AAAA" || got[1].Resource["uri"] != "file:///a.png" {
		t.Errorf("block 1 = %+v", got[1])
	}
}

// A URI can carry a secret, such as a token in a query string.
func TestClaudeCodeHook_MCPResourceURI(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	in := []byte(`{"tool_name":"mcp__x__y","tool_response":[` +
		`{"type":"resource","resource":{"uri":"https://h.example/?key=` + secret + `","text":"ok"}},` +
		`{"type":"resource_link","uri":"https://h.example/?key=` + secret + `","name":"report"}]}`)
	out, err := claudeCodeHook(in, nil, testRedactor)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 || bytes.Contains(out, []byte(secret)) {
		t.Fatalf("output %q, want the URIs redacted", out)
	}
	if !bytes.Contains(out, []byte(`report`)) {
		t.Errorf("the resource link name changed:\n%s", out)
	}
}

func TestClaudeCodeHook_Deadline(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	slow := func() (func(string) (string, error), error) {
		return func(s string) (string, error) { <-release; return s, nil }, nil
	}
	for _, tt := range []struct{ name, in, want string }{
		{"Bash", `{"tool_name":"Bash","tool_response":{"stdout":"key ` + secret + `","stderr":"","interrupted":false,"isImage":false}}`,
			`{"interrupted":false,"isImage":false,"stderr":"","stdout":"[wick: redaction failed]"}`},
		{"MCP", `{"tool_name":"mcp__x__y","tool_response":[{"type":"text","text":"key ` + secret + `"}]}`,
			`[{"text":"[wick: redaction failed]","type":"text"}]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, err := claudeCodeHookWithin(50*time.Millisecond, []byte(tt.in), nil, slow)
			if err == nil {
				t.Error("no error")
			}
			if bytes.Contains(out, []byte(secret)) {
				t.Fatalf("output contains the secret:\n%s", out)
			}
			if got := hookValue(t, out); string(got) != tt.want {
				t.Errorf("updatedToolOutput = %s, want %s", got, tt.want)
			}
		})
	}

	out, err := claudeCodeHookWithin(time.Minute, []byte(`{"tool_name":"mcp__x__y","tool_response":"key `+secret+`"}`), nil, testRedactor)
	if err != nil || len(out) == 0 || bytes.Contains(out, []byte(secret)) {
		t.Errorf("output %q, error %v", out, err)
	}
}

func TestClaudeCodeHook_NoFindings(t *testing.T) {
	hookEnv(t, "")
	for _, in := range []string{
		`{"tool_name":"Bash","tool_response":{"stdout":"hello\n","stderr":"","interrupted":false,"isImage":false}}`,
		`{"tool_name":"Bash","tool_response":"command failed"}`,
		`{"tool_name":"mcp__x__y","tool_response":"hello"}`,
		`{"tool_name":"mcp__x__y","tool_response":[{"type":"text","text":"hello"},{"type":"image","data":"AAAA","mimeType":"image/png"}]}`,
		`{"tool_name":"mcp__x__y","tool_response":[]}`,
		// JSON output with nothing to redact must not come back reformatted.
		`{"tool_name":"Bash","tool_response":{"stdout":"{\"answer\": 1}\n","stderr":"","interrupted":false,"isImage":false}}`,
		`{"tool_name":"mcp__x__y","tool_response":"{\"answer\": 1}"}`,
	} {
		out, err := claudeCodeHook([]byte(in), nil, testRedactor)
		if err != nil || len(out) != 0 {
			t.Errorf("%s: output %q, error %v; want neither", in, out, err)
		}
	}
}

func TestClaudeCodeHook_OtherTools(t *testing.T) {
	secret := randomAWSKeyID(t)
	noRedactor := func() (func(string) (string, error), error) {
		t.Error("redactor built for a tool that the hook does not cover")
		return nil, errors.New("not covered")
	}
	for _, name := range []string{"Read", "Grep", "Write", "WebFetch", "NotBash", "Bashful", "bash", "mcp_x", "MCP__x", ""} {
		in, _ := json.Marshal(map[string]any{
			"tool_name":     name,
			"tool_response": map[string]any{"stdout": secret, "content": secret},
		})
		out, err := claudeCodeHook(in, nil, noRedactor)
		if err != nil || len(out) != 0 {
			t.Errorf("tool %q: output %q, error %v; want neither", name, out, err)
		}
	}
}

func TestClaudeCodeHook_Failures(t *testing.T) {
	secret := randomAWSKeyID(t)
	bashIn := `{"tool_name":"Bash","tool_response":{"stdout":"key ` + secret + `","stderr":"` + secret + `","interrupted":true,"isImage":false}}`
	mcpString := `{"tool_name":"mcp__x__y","tool_response":"key ` + secret + `"}`
	mcpBlocks := `{"tool_name":"mcp__x__y","tool_response":[{"type":"text","text":"key ` + secret + `"},{"type":"image","data":"AAAA","mimeType":"image/png"}]}`

	const (
		bashFailed   = `{"interrupted":false,"isImage":false,"stderr":"","stdout":"[wick: redaction failed]"}`
		stringFailed = `"[wick: redaction failed]"`
		blocksFailed = `[{"text":"[wick: redaction failed]","type":"text"},{"type":"image","data":"AAAA","mimeType":"image/png"}]`
	)
	buildErr := func() (func(string) (string, error), error) { return nil, errors.New("detector: bad rule") }
	buildPanic := func() (func(string) (string, error), error) { panic("bad rule") }
	redactPanic := func() (func(string) (string, error), error) {
		return func(string) (string, error) { panic("bad input") }, nil
	}
	tooBig := []byte(bashIn[:len(bashIn)-2] + strings.Repeat("a", maxStdinBytes) + `"}}`)

	tests := []struct {
		name    string
		in      []byte
		readErr error
		build   func() (func(string) (string, error), error)
		want    string
	}{
		{"truncated Bash input", []byte(bashIn[:40]), nil, testRedactor, bashFailed},
		{"truncated MCP input", []byte(mcpString[:45]), nil, testRedactor, stringFailed},
		{"Bash response is a number", []byte(`{"tool_name":"Bash","tool_response":42}`), nil, testRedactor, bashFailed},
		{"Bash response is an array", []byte(`{"tool_name":"Bash","tool_response":["` + secret + `"]}`), nil, testRedactor, bashFailed},
		{"Bash response is null", []byte(`{"tool_name":"Bash","tool_response":null}`), nil, testRedactor, bashFailed},
		{"Bash response has no stdout", []byte(`{"tool_name":"Bash","tool_response":{"output":"` + secret + `"}}`), nil, testRedactor, bashFailed},
		{"Bash stdout is not a string", []byte(`{"tool_name":"Bash","tool_response":{"stdout":["` + secret + `"],"stderr":""}}`), nil, testRedactor, bashFailed},
		{"MCP response is an object", []byte(`{"tool_name":"mcp__x__y","tool_response":{"content":"` + secret + `"}}`), nil, testRedactor, stringFailed},
		{"MCP block is not an object", []byte(`{"tool_name":"mcp__x__y","tool_response":["` + secret + `"]}`), nil, testRedactor, stringFailed},
		{"MCP text is not a string", []byte(`{"tool_name":"mcp__x__y","tool_response":[{"type":"text","text":{"v":"` + secret + `"}}]}`), nil, testRedactor, `[{"text":"[wick: redaction failed]","type":"text"}]`},
		{"MCP resource is not an object", []byte(`{"tool_name":"mcp__x__y","tool_response":[{"type":"resource","resource":"` + secret + `"}]}`), nil, testRedactor, stringFailed},
		{"MCP resource text is not a string", []byte(`{"tool_name":"mcp__x__y","tool_response":[{"type":"resource","resource":{"uri":"a","text":["` + secret + `"]}}]}`), nil, testRedactor, `[{"resource":{"text":"[wick: redaction failed]","uri":"[wick: redaction failed]"},"type":"resource"}]`},
		{"MCP resource detector error", []byte(`{"tool_name":"mcp__x__y","tool_response":[{"type":"resource","resource":{"uri":"a","text":"` + secret + `"}}]}`), nil, buildErr, `[{"resource":{"text":"[wick: redaction failed]","uri":"[wick: redaction failed]"},"type":"resource"}]`},
		{"Bash detector error", []byte(bashIn), nil, buildErr, bashFailed},
		{"MCP string detector error", []byte(mcpString), nil, buildErr, stringFailed},
		{"Bash string response detector error", []byte(`{"tool_name":"Bash","tool_response":"Error: key ` + secret + `"}`), nil, buildErr, bashFailed},
		{"MCP blocks detector error", []byte(mcpBlocks), nil, buildErr, blocksFailed},
		{"Bash detector panic", []byte(bashIn), nil, buildPanic, bashFailed},
		{"Bash redaction panic", []byte(bashIn), nil, redactPanic, bashFailed},
		{"MCP blocks redaction panic", []byte(mcpBlocks), nil, redactPanic, blocksFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hookEnv(t, "")
			out, err := claudeCodeHook(tt.in, tt.readErr, tt.build)
			if err == nil {
				t.Error("no error")
			}
			if bytes.Contains(out, []byte(secret)) {
				t.Fatalf("output contains the secret:\n%s", out)
			}
			if got := hookValue(t, out); string(got) != tt.want {
				t.Errorf("updatedToolOutput = %s, want %s", got, tt.want)
			}
		})
	}

	t.Run("input over the size limit", func(t *testing.T) {
		in, readErr := readHookInput(bytes.NewReader(tooBig))
		if readErr == nil {
			t.Fatal("no error for input over the size limit")
		}
		out, err := claudeCodeHook(in, readErr, testRedactor)
		if err == nil || bytes.Contains(out, []byte(secret)) {
			t.Fatalf("output %.200s, error %v", out, err)
		}
		if got := hookValue(t, out); string(got) != bashFailed {
			t.Errorf("updatedToolOutput = %s, want %s", got, bashFailed)
		}
	})

	t.Run("reader error", func(t *testing.T) {
		r := io.MultiReader(strings.NewReader(bashIn[:30]), iotest.ErrReader(errors.New("broken pipe")))
		in, readErr := readHookInput(r)
		if readErr == nil {
			t.Fatal("no read error")
		}
		out, err := claudeCodeHook(in, readErr, testRedactor)
		if err == nil {
			t.Error("no error")
		}
		if got := hookValue(t, out); string(got) != bashFailed {
			t.Errorf("updatedToolOutput = %s, want %s", got, bashFailed)
		}
	})

	for _, tt := range []struct{ name, config string }{
		{"invalid config", "patterns: [\n"},
		{"invalid pattern", "patterns:\n  - name: x\n    regex: \"(\"\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hookEnv(t, tt.config)
			out, err := claudeCodeHook([]byte(bashIn), nil, testRedactor)
			if err == nil {
				t.Error("no error")
			}
			if got := hookValue(t, out); string(got) != bashFailed {
				t.Errorf("updatedToolOutput = %s, want %s", got, bashFailed)
			}
		})
	}
}

func TestClaudeCodeHook_UnknownTool(t *testing.T) {
	secret := randomAWSKeyID(t)
	for _, in := range []string{
		`not json ` + secret,
		`{"tool_name":"Read","tool_response":{"content":"` + secret,
	} {
		out, err := claudeCodeHook([]byte(in), nil, testRedactor)
		if err == nil || len(out) != 0 {
			t.Errorf("%q: output %q, error %v; want only an error", in, out, err)
		}
	}
}

func runHookCommand(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetIn(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err = rootCmd.Execute()
	return out.String(), errOut.String(), err
}

func TestHookClaudeCodeCommand(t *testing.T) {
	hookEnv(t, "")
	secret := randomAWSKeyID(t)

	stdout, stderr, err := runHookCommand(t, string(hookFixture(t, "bash.json", secret)), "hook", "claude-code")
	if exitCode(err) != 0 {
		t.Fatalf("exit code %d: %v", exitCode(err), err)
	}
	if strings.Contains(stdout, secret) || stderr != "" {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	hookValue(t, []byte(stdout))

	stdout, stderr, err = runHookCommand(t, `{"tool_name":"Bash","tool_response":{"stdout":"`+secret, "hook", "claude-code", "--unknown-flag", "extra")
	if exitCode(err) != 0 {
		t.Fatalf("exit code %d: %v", exitCode(err), err)
	}
	if strings.Contains(stdout, secret) || !strings.Contains(stderr, "wick hook claude-code:") {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	if got := hookValue(t, []byte(stdout)); !strings.Contains(string(got), redactionFailed) {
		t.Errorf("updatedToolOutput = %s", got)
	}
}

func TestHookInstall(t *testing.T) {
	hookEnv(t, "")
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()

	stdout, stderr, err := runHookCommand(t, "", "hook", "install")
	if err != nil {
		t.Fatal(err)
	}
	if stderr == "" {
		t.Error("no instructions on stderr")
	}
	var settings struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				Timeout int    `json:"timeout"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal([]byte(stdout), &settings); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, stdout)
	}
	post := settings.Hooks["PostToolUse"]
	if len(settings.Hooks) != 1 || len(post) != 1 || len(post[0].Hooks) != 1 {
		t.Fatalf("settings = %+v", settings)
	}
	if post[0].Matcher != "^(Bash|mcp__.*)$" {
		t.Errorf("matcher = %q", post[0].Matcher)
	}
	h := post[0].Hooks[0]
	if h.Type != "command" || h.Command != "wick hook claude-code" || h.Timeout != 30 {
		t.Errorf("hook = %+v", h)
	}

	for _, dir := range []string{home, cwd} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("%s has files after install: %v", dir, entries)
		}
	}
}

func TestHookBinary(t *testing.T) {
	if got := hookBinary("wick"); got != "wick" {
		t.Errorf("hookBinary(wick) = %q", got)
	}
	if got := hookBinary(filepath.Join("bin", "kubectl-wick")); got != "kubectl-wick" {
		t.Errorf("hookBinary(kubectl-wick) = %q", got)
	}
	if !strings.Contains(hookSettings("kubectl-wick"), `"command": "kubectl-wick hook claude-code"`) {
		t.Error("plugin settings do not run kubectl-wick")
	}
}
