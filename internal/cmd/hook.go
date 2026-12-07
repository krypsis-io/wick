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
	"time"

	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/internal/config"
	"github.com/spf13/cobra"
)

// redactionFailed replaces tool output that the hook could not redact.
const redactionFailed = format.RedactionFailed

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
model. It uses the same detector as plain wick. The agent can write
.wick.yaml, so the hook reads only patterns and blocklist from that file. It
writes nothing when there is nothing to redact, and it ignores other tools.

When the hook cannot redact the output, or when redaction takes more than 20
seconds, it replaces the text with ` + redactionFailed + ` and writes the
error to stderr. It always exits 0.

Print the settings for Claude Code with:

  wick hook install`,
	Args: cobra.ArbitraryArgs,
	// A changed settings line must not make the hook exit with a usage error.
	FParseErrWhitelist: cobra.FParseErrWhitelist{UnknownFlags: true},
	RunE: func(c *cobra.Command, _ []string) error {
		in, readErr := readHookInput(c.InOrStdin())
		newRedactor := func() (func(string) (string, error), error) { return newHookRedactor(c.ErrOrStderr()) }
		out, err := claudeCodeHookWithin(hookDeadline, in, readErr, newRedactor)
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

// newHookRedactor builds the redaction from the configuration files. The agent
// can write the project file (.wick.yaml), so it is loaded as in proxy mode:
// it can only add detection. The ipv4 and ipv6 rules stay on, as in plain
// wick. Notices about ignored settings go to notice.
func newHookRedactor(notice io.Writer) (func(string) (string, error), error) {
	cfg, err := config.LoadProxy(config.ProxyOptions{RedactIPs: true, Mode: "hook mode"}, notice)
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
	return func(s string) (string, error) {
		out, findings, err := format.ProcessStrict(s, detector, replacer)
		if err != nil {
			return "", err
		}
		// format.ProcessStrict can reformat JSON with no findings. The hook
		// must not change output that has nothing to redact.
		if len(findings) == 0 {
			return s, nil
		}
		return out, nil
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

// hookDeadline is shorter than the 30 second timeout in the hook settings.
// Claude Code discards the output of a hook that times out, so the model
// would get the original output.
const hookDeadline = 20 * time.Second

// claudeCodeHookWithin runs claudeCodeHook. When it does not finish within
// timeout, the output replaces the tool text with redactionFailed.
func claudeCodeHookWithin(timeout time.Duration, in []byte, readErr error, newRedactor func() (func(string) (string, error), error)) ([]byte, error) {
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := claudeCodeHook(in, readErr, newRedactor)
		done <- result{out, err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.out, r.err
	case <-timer.C:
	}
	err := fmt.Errorf("redaction did not finish within %s", timeout)
	kind, resp, _ := parseHookInput(in, readErr)
	if kind == hookOtherTool {
		return nil, err
	}
	return hookOutput(failedResponse(kind, resp)), err
}

// parseHookInput returns the tool kind and the tool response of in. When in
// cannot be parsed, it returns the error and the kind from the tool name that
// it can find.
func parseHookInput(in []byte, readErr error) (hookTool, json.RawMessage, error) {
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
		if m := toolNameField.FindSubmatch(in); m != nil {
			return hookToolKind(string(m[1])), nil, readErr
		}
		return hookOtherTool, nil, readErr
	}
	return hookToolKind(input.ToolName), input.ToolResponse, nil
}

// claudeCodeHook returns the hook output for the PostToolUse input in. The
// output is empty when the tool is not covered or nothing was redacted. When
// err is not nil and the tool is covered, the output replaces the tool text
// with redactionFailed, so the original output is never passed on.
func claudeCodeHook(in []byte, readErr error, newRedactor func() (func(string) (string, error), error)) (out []byte, err error) {
	kind, resp, err := parseHookInput(in, readErr)
	if kind == hookOtherTool {
		return nil, err
	}
	if err != nil {
		return hookOutput(failedResponse(kind, nil)), err
	}

	defer func() {
		if r := recover(); r != nil {
			out = hookOutput(failedResponse(kind, resp))
			err = fmt.Errorf("redaction failed: %v", r)
		}
	}()

	redact, err := newRedactor()
	if err != nil {
		return hookOutput(failedResponse(kind, resp)), err
	}
	var (
		value   json.RawMessage
		changed bool
	)
	if kind == hookBash {
		value, changed, err = redactBashResponse(resp, redact)
	} else {
		value, changed, err = redactMCPResponse(resp, redact)
	}
	if err != nil {
		return hookOutput(failedResponse(kind, resp)), err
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
		switch blockType(block) {
		case "text":
			blocks[i] = mustJSON(map[string]json.RawMessage{"type": mustJSON("text"), "text": failedString})
		case "resource":
			var res map[string]json.RawMessage
			if json.Unmarshal(block["resource"], &res) != nil || res == nil {
				return failedString
			}
			for _, key := range []string{"text", "uri"} {
				if _, ok := res[key]; ok {
					res[key] = failedString
				}
			}
			block["resource"] = mustJSON(res)
			blocks[i] = mustJSON(block)
		case "resource_link":
			if _, ok := block["uri"]; ok {
				block["uri"] = failedString
				blocks[i] = mustJSON(block)
			}
		}
	}
	return mustJSON(blocks)
}

func blockType(b map[string]json.RawMessage) string {
	var typ string
	_ = json.Unmarshal(b["type"], &typ)
	return typ
}

// isJSONString reports whether v holds a JSON string. json.Unmarshal also
// accepts null for a string and leaves it empty.
func isJSONString(v json.RawMessage) bool {
	return bytes.HasPrefix(bytes.TrimSpace(v), []byte(`"`))
}

// redactString redacts resp when it is a JSON string. ok is false when resp
// is another JSON value.
func redactString(resp json.RawMessage, redact func(string) (string, error)) (value json.RawMessage, changed, ok bool, err error) {
	var s string
	if !isJSONString(resp) || json.Unmarshal(resp, &s) != nil {
		return nil, false, false, nil
	}
	r, err := redact(s)
	if err != nil {
		return nil, false, true, err
	}
	return mustJSON(r), r != s, true, nil
}

// redactBashResponse redacts stdout and stderr of a Bash tool response and
// keeps the other fields. A failed call can give the response as a string.
// The redacted string is returned in the Bash object shape, because Claude
// Code can give the model the original output when the replacement does not
// have the documented shape of the tool.
func redactBashResponse(resp json.RawMessage, redact func(string) (string, error)) (json.RawMessage, bool, error) {
	if v, changed, ok, err := redactString(resp, redact); ok {
		if err != nil {
			return nil, false, err
		}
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
		v, c, ok, err := redactString(raw, redact)
		if !ok {
			return nil, false, fmt.Errorf("bash tool_response %s is not a string", key)
		}
		if err != nil {
			return nil, false, fmt.Errorf("bash tool_response %s: %w", key, err)
		}
		fields[key] = v
		changed = changed || c
	}
	return mustJSON(fields), changed, nil
}

// redactFields redacts the string fields of m that are named in keys. A
// field that is missing is skipped. A field that is not a string is an error.
func redactFields(m map[string]json.RawMessage, redact func(string) (string, error), keys ...string) (bool, error) {
	changed := false
	for _, key := range keys {
		raw, ok := m[key]
		if !ok {
			continue
		}
		v, c, ok, err := redactString(raw, redact)
		if !ok {
			return false, fmt.Errorf("%s is not a string", key)
		}
		if err != nil {
			return false, fmt.Errorf("%s: %w", key, err)
		}
		if c {
			m[key] = v
			changed = true
		}
	}
	return changed, nil
}

// redactMCPResponse redacts an MCP tool response: a string, or an array of
// content blocks. It redacts the text of text blocks, the text and uri of
// embedded resource blocks and the uri of resource links, and keeps the other
// blocks as they are. A resource blob is base64 and is not decoded.
func redactMCPResponse(resp json.RawMessage, redact func(string) (string, error)) (json.RawMessage, bool, error) {
	if v, changed, ok, err := redactString(resp, redact); ok {
		return v, changed, err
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
		switch blockType(block) {
		case "text":
			v, c, ok, err := redactString(block["text"], redact)
			if !ok {
				return nil, false, fmt.Errorf("mcp tool_response block %d has no text string", i)
			}
			if err != nil {
				return nil, false, fmt.Errorf("mcp tool_response block %d: %w", i, err)
			}
			if c {
				block["text"] = v
				blocks[i] = mustJSON(block)
				changed = true
			}
		case "resource":
			var res map[string]json.RawMessage
			if err := json.Unmarshal(block["resource"], &res); err != nil || res == nil {
				return nil, false, fmt.Errorf("mcp tool_response block %d has no resource object", i)
			}
			c, err := redactFields(res, redact, "text", "uri")
			if err != nil {
				return nil, false, fmt.Errorf("mcp tool_response block %d resource: %w", i, err)
			}
			if c {
				block["resource"] = mustJSON(res)
				blocks[i] = mustJSON(block)
				changed = true
			}
		case "resource_link":
			c, err := redactFields(block, redact, "uri")
			if err != nil {
				return nil, false, fmt.Errorf("mcp tool_response block %d: %w", i, err)
			}
			if c {
				blocks[i] = mustJSON(block)
				changed = true
			}
		}
	}
	return mustJSON(blocks), changed, nil
}
