package cmd

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/redact"
)

// unparsedSecret returns a Secret JSON object followed by a text line, and
// the generated data value in it.
func unparsedSecret(t *testing.T) (in, value string) {
	t.Helper()
	value = base64.StdEncoding.EncodeToString([]byte(randomString(t)))
	return "{\n  \"kind\": \"Secret\",\n  \"data\": {\n    \"app.conf\": \"" + value + "\"\n  }\n}\ndone\n", value
}

func TestClaudeCodeHook_UnparsedSecret(t *testing.T) {
	hookEnv(t, "")
	stdout, value := unparsedSecret(t)
	resp, err := json.Marshal(map[string]any{
		"tool_name":     "Bash",
		"tool_response": map[string]any{"stdout": stdout, "stderr": "", "interrupted": false, "isImage": false},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := claudeCodeHook(resp, nil, testRedactor)
	if !errors.Is(err, format.ErrUnparsedSecret) {
		t.Errorf("error = %v, want ErrUnparsedSecret", err)
	}
	if strings.Contains(string(out), value) {
		t.Fatalf("output contains the Secret value:\n%s", out)
	}
	if got, want := string(hookValue(t, out)), string(failedBashValue); got != want {
		t.Errorf("updatedToolOutput = %s, want %s", got, want)
	}
}

func TestProcessInput_UnparsedSecret(t *testing.T) {
	d, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	in, value := unparsedSecret(t)
	stdout, _, err := runCaptured(t, "", func() error {
		_, err := processInput(in, d, redact.Redacted, "")
		return err
	})
	if !errors.Is(err, format.ErrUnparsedSecret) {
		t.Errorf("error = %v, want ErrUnparsedSecret", err)
	}
	if strings.TrimSpace(stdout) != format.RedactionFailed || strings.Contains(stdout, value) {
		t.Errorf("stdout = %q, want %q", stdout, format.RedactionFailed)
	}

	dir, outDir := t.TempDir(), filepath.Join(t.TempDir(), "out")
	writeTestFile(t, filepath.Join(dir, "secret.json"), in)
	writeTestFile(t, filepath.Join(dir, "other.txt"), "hello\n")
	_, _, err = runCaptured(t, "", func() error {
		_, err := processDir(dir, outDir, d, redact.Redacted, "")
		return err
	})
	if err == nil {
		t.Error("processDir did not report the file that could not be redacted")
	}
	if got, _ := os.ReadFile(filepath.Join(outDir, "secret.json")); string(got) != format.RedactionFailed {
		t.Errorf("secret.json output = %q, want %q", got, format.RedactionFailed)
	}
	if got, _ := os.ReadFile(filepath.Join(outDir, "other.txt")); string(got) != "hello\n" {
		t.Errorf("other.txt output = %q", got)
	}
}
