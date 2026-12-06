# Design: Claude Code hook

Status: proposed. Issue #78.

## Problem

An AI agent reads tool output: command output, files and MCP results. A secret in that output goes into the model context, and from there into transcripts and provider logs. `wick run` covers the Kubernetes API. It does not cover a `cat .env`, a `docker inspect` or an MCP tool that returns credentials.

## Solution

A `wick hook claude-code` command that Claude Code runs as a `PostToolUse` hook. Claude Code sends the hook a JSON object on stdin with the tool name, the tool input and the tool response. The hook redacts the response and returns it as `updatedToolOutput`. Claude Code then gives the model the redacted output instead of the original.

```json
{"hooks": {"PostToolUse": [
  {"matcher": "Bash|mcp__.*", "hooks": [{"type": "command", "command": "wick hook claude-code", "timeout": 30}]}
]}}
```

`wick hook install` prints this snippet. It does not edit settings files.

## Behavior

- Bash: redact `stdout` and `stderr` with the same detector and configuration as plain `wick`. Keep `interrupted` and `isImage`. The exit code and the command do not change, because the command runs as the user wrote it.
- MCP tools: redact each text content block. Leave other block types unchanged.
- Other tools: return no change. Read and Grep are not in the first release. The documentation does not list their output shapes for `updatedToolOutput`. A later version can add them after a test shows the shape.
- Output with no findings: return no change, so Claude Code keeps the original object.
- `--tokenize` is not supported in the first release. The hook runs once for each tool call, so a token map would need a session store.

## Failure

A `PostToolUse` hook runs after the tool. If the hook fails or times out, Claude Code shows the original output. So the hook must not fail:

- On a redaction error, return `updatedToolOutput` with the text `[wick: redaction failed]` in place of the output.
- On input that the hook cannot parse, exit 0 with the same replacement for the fields it can find, and write the error to stderr.
- A missing `wick` binary cannot be handled by the hook itself. The docs state this limit.

## Threat model

The hook is a guardrail. It protects the model context from secrets that a tool prints during normal work.

- The raw output still exists in Claude Code. The transcript file and telemetry can hold it.
- The agent can write a secret to a file and read it with a tool that the hook does not cover.
- The detector decides what is a secret, as in plain `wick`.

## Tests

- Unit tests with recorded hook input for Bash and MCP: a generated secret in stdout, stderr and an MCP text block is redacted. Other fields are unchanged.
- A test for each failure path: the output is replaced, never passed through.
- A manual check in Claude Code before the release: a Bash `echo` of a generated secret and one MCP call. Record what the model receives in the pull request.

## Later

- Read and Grep, after a test confirms their output shapes.
- A session token map for `--tokenize`.
- A plugin that ships the hook configuration.
