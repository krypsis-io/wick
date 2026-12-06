package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/internal/config"
	"github.com/spf13/cobra"
)

// redactionFailed replaces tool output that the hook could not redact.
const redactionFailed = "[wick: redaction failed]"

var hookCmd = &cobra.Command{
	Use:   "hook",
	Short: "Redact the tool output of an AI agent in an agent hook",
	Long: `Hook commands redact the output of agent tools before the model sees it.

  wick hook install       print the Claude Code settings for the hook
  wick hook claude-code   run as a Claude Code PostToolUse hook`,
}

var hookClaudeCodeCmd = &cobra.Command{
	Use:   "claude-code",
	Short: "Redact Bash and MCP tool output as a Claude Code PostToolUse hook",
	Long: `Claude Code runs this command as a PostToolUse hook. It reads the hook
input on stdin, redacts the stdout and stderr of a Bash call and the text of
an MCP result, and writes the redacted output for Claude Code to give the
model. It uses the same detector and configuration as plain wick. It writes
nothing when there is nothing to redact, and it ignores other tools.

When the hook cannot redact the output, it replaces the text with
` + redactionFailed + ` and writes the error to stderr. It always exits 0.

Print the settings for Claude Code with:

  wick hook install`,
	Args: cobra.ArbitraryArgs,
	// A changed settings line must not make the hook exit with a usage error.
	FParseErrWhitelist: cobra.FParseErrWhitelist{UnknownFlags: true},
	RunE: func(c *cobra.Command, _ []string) error {
		in, readErr := readHookInput(c.InOrStdin())
		out, err := claudeCodeHook(in, readErr, newHookRedactor)
		if err != nil {
			_, _ = fmt.Fprintf(c.ErrOrStderr(), "wick hook claude-code: %v\n", err)
		}
		if len(out) > 0 {
			if _, werr := c.OutOrStdout().Write(out); werr != nil {
				_, _ = fmt.Fprintf(c.ErrOrStderr(), "wick hook claude-code: %v\n", werr)
			}
		}
		return nil
	},
}

var hookInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Print the Claude Code settings for the wick hook",
	Long: `Install prints the Claude Code settings that run wick as a PostToolUse
hook for Bash and MCP tools. It does not edit any file. Add the settings to a
Claude Code settings file yourself.`,
	Args: cobra.NoArgs,
	RunE: func(c *cobra.Command, _ []string) error {
		if _, err := fmt.Fprint(c.OutOrStdout(), hookSettings(hookBinary(os.Args[0]))); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(c.ErrOrStderr(), "Add these settings to a Claude Code settings file, such as ~/.claude/settings.json or .claude/settings.json in a project.")
		return nil
	},
}

func init() {
	hookCmd.AddCommand(hookClaudeCodeCmd, hookInstallCmd)
	rootCmd.AddCommand(hookCmd)
}

// hookBinary returns the name of the binary that the hook settings run.
func hookBinary(arg0 string) string {
	if pluginMode(arg0) {
		return "kubectl-wick"
	}
	return "wick"
}

// hookSettings returns the Claude Code settings that run the hook. The
// matcher is an unanchored regular expression, so it needs ^ and $.
func hookSettings(binary string) string {
	return `{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "^(Bash|mcp__.*)$",
        "hooks": [
          {
            "type": "command",
            "command": "` + binary + ` hook claude-code",
            "timeout": 30
          }
        ]
      }
    ]
  }
}
`
}

// readHookInput reads at most maxStdinBytes. On an error it also returns the
// bytes that it read, so that the tool name can still be found.
func readHookInput(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxStdinBytes+1))
	if err != nil {
		return data, fmt.Errorf("reading stdin: %w", err)
	}
	if len(data) > maxStdinBytes {
		return data[:maxStdinBytes], fmt.Errorf("stdin exceeds maximum size of %d bytes", maxStdinBytes)
	}
	return data, nil
}

// newHookRedactor builds the redaction of plain wick from the configuration
// files.
func newHookRedactor() (func(string) string, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	base, err := resolveReplacer(cfg)
	if err != nil {
		return nil, err
	}
	replacer := applyPerPatternReplacements(base, cfg.CustomPatterns)
	detector, err := newDetector(cfg)
	if err != nil {
		return nil, err
	}
	return func(s string) string {
		out, findings := format.Process(s, detector, replacer)
		// format.Process can reformat JSON with no findings. The hook must not
		// change output that has nothing to redact.
		if len(findings) == 0 {
			return s
		}
		return out
	}, nil
}

type hookTool int

const (
	hookOtherTool hookTool = iota
	hookBash
	hookMCP
)

func hookToolKind(name string) hookTool {
	switch {
	case name == "Bash":
		return hookBash
	case strings.HasPrefix(name, "mcp__"):
		return hookMCP
	default:
		return hookOtherTool
	}
}

// toolNameField finds the tool name in input that is not valid JSON, for
// example input that was cut off at the size limit.
var toolNameField = regexp.MustCompile(`"tool_name"\s*:\s*"([^"\\]*)"`)

// claudeCodeHook returns the hook output for the PostToolUse input in. The
// output is empty when the tool is not covered or nothing was redacted. When
// err is not nil and the tool is covered, the output replaces the tool text
// with redactionFailed, so the original output is never passed on.
func claudeCodeHook(in []byte, readErr error, newRedactor func() (func(string) string, error)) (out []byte, err error) {
	var input struct {
		ToolName     string          `json:"tool_name"`
		ToolResponse json.RawMessage `json:"tool_response"`
	}
	if readErr == nil {
		readErr = json.Unmarshal(in, &input)
		if readErr != nil {
			readErr = fmt.Errorf("parsing hook input: %w", readErr)
		}
	}
	if readErr != nil {
		var kind hookTool
		if m := toolNameField.FindSubmatch(in); m != nil {
			kind = hookToolKind(string(m[1]))
		}
		if kind == hookOtherTool {
			return nil, readErr
		}
		return hookOutput(failedResponse(kind, nil)), readErr
	}

	kind := hookToolKind(input.ToolName)
	if kind == hookOtherTool {
		return nil, nil
	}

	defer func() {
		if r := recover(); r != nil {
			out = hookOutput(failedResponse(kind, input.ToolResponse))
			err = fmt.Errorf("redaction failed: %v", r)
		}
	}()

	redact, err := newRedactor()
	if err != nil {
		return hookOutput(failedResponse(kind, input.ToolResponse)), err
	}
	var (
		value   json.RawMessage
		changed bool
	)
	if kind == hookBash {
		value, changed, err = redactBashResponse(input.ToolResponse, redact)
	} else {
		value, changed, err = redactMCPResponse(input.ToolResponse, redact)
	}
	if err != nil {
		return hookOutput(failedResponse(kind, input.ToolResponse)), err
	}
	if !changed {
		return nil, nil
	}
	return hookOutput(value), nil
}

// hookOutput wraps the replacement tool output in the PostToolUse output.
func hookOutput(value json.RawMessage) []byte {
	out, err := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     "PostToolUse",
			"updatedToolOutput": value,
		},
	})
	if err != nil {
		// value is always valid JSON, so this cannot happen.
		panic(err)
	}
	return append(out, '\n')
}

var (
	failedString    = mustJSON(redactionFailed)
	failedBashValue = mustJSON(map[string]any{
		"stdout":      redactionFailed,
		"stderr":      "",
		"interrupted": false,
		"isImage":     false,
	})
)

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// failedResponse returns the replacement for a tool response that could not
// be redacted, in the shape of resp where that shape is known.
func failedResponse(kind hookTool, resp json.RawMessage) json.RawMessage {
	if kind == hookBash {
		return failedBashValue
	}
	if isJSONString(resp) {
		return failedString
	}
	var blocks []json.RawMessage
	if json.Unmarshal(resp, &blocks) != nil || len(blocks) == 0 {
		return failedString
	}
	for i, raw := range blocks {
		var block map[string]json.RawMessage
		if json.Unmarshal(raw, &block) != nil || block == nil {
			return failedString
		}
		if isTextBlock(block) {
			blocks[i] = mustJSON(map[string]json.RawMessage{"type": mustJSON("text"), "text": failedString})
		}
	}
	return mustJSON(blocks)
}

func isTextBlock(b map[string]json.RawMessage) bool {
	var typ string
	return json.Unmarshal(b["type"], &typ) == nil && typ == "text"
}

// isJSONString reports whether v holds a JSON string. json.Unmarshal also
// accepts null for a string and leaves it empty.
func isJSONString(v json.RawMessage) bool {
	return bytes.HasPrefix(bytes.TrimSpace(v), []byte(`"`))
}

// redactString redacts resp when it is a JSON string. ok is false when resp
// is another JSON value.
func redactString(resp json.RawMessage, redact func(string) string) (value json.RawMessage, changed, ok bool) {
	var s string
	if !isJSONString(resp) || json.Unmarshal(resp, &s) != nil {
		return nil, false, false
	}
	r := redact(s)
	return mustJSON(r), r != s, true
}

// redactBashResponse redacts stdout and stderr of a Bash tool response and
// keeps the other fields. A failed call can give the response as a string.
// The redacted string is returned in the Bash object shape, because Claude
// Code can give the model the original output when the replacement does not
// have the documented shape of the tool.
func redactBashResponse(resp json.RawMessage, redact func(string) string) (json.RawMessage, bool, error) {
	if v, changed, ok := redactString(resp, redact); ok {
		return mustJSON(map[string]json.RawMessage{
			"stdout":      v,
			"stderr":      mustJSON(""),
			"interrupted": mustJSON(false),
			"isImage":     mustJSON(false),
		}), changed, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(resp, &fields); err != nil || fields == nil {
		return nil, false, errors.New("bash tool_response is not an object or a string")
	}
	if _, ok := fields["stdout"]; !ok {
		return nil, false, errors.New("bash tool_response has no stdout")
	}
	changed := false
	for _, key := range []string{"stdout", "stderr"} {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		v, c, ok := redactString(raw, redact)
		if !ok {
			return nil, false, fmt.Errorf("bash tool_response %s is not a string", key)
		}
		fields[key] = v
		changed = changed || c
	}
	return mustJSON(fields), changed, nil
}

// redactMCPResponse redacts an MCP tool response: a string, or an array of
// content blocks in which the text blocks are redacted and the other blocks
// are kept as they are.
func redactMCPResponse(resp json.RawMessage, redact func(string) string) (json.RawMessage, bool, error) {
	if v, changed, ok := redactString(resp, redact); ok {
		return v, changed, nil
	}
	if !bytes.HasPrefix(bytes.TrimSpace(resp), []byte("[")) {
		return nil, false, errors.New("mcp tool_response is not a string or an array")
	}
	var blocks []json.RawMessage
	if err := json.Unmarshal(resp, &blocks); err != nil {
		return nil, false, fmt.Errorf("mcp tool_response: %w", err)
	}
	changed := false
	for i, raw := range blocks {
		var block map[string]json.RawMessage
		if err := json.Unmarshal(raw, &block); err != nil || block == nil {
			return nil, false, fmt.Errorf("mcp tool_response block %d is not an object", i)
		}
		if !isTextBlock(block) {
			continue
		}
		v, c, ok := redactString(block["text"], redact)
		if !ok {
			return nil, false, fmt.Errorf("mcp tool_response block %d has no text string", i)
		}
		if c {
			block["text"] = v
			blocks[i] = mustJSON(block)
			changed = true
		}
	}
	return mustJSON(blocks), changed, nil
}
