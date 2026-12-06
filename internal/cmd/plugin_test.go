package cmd

import (
	"bytes"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestPluginMode(t *testing.T) {
	tests := []struct {
		arg0 string
		want bool
	}{
		{"kubectl-wick", true},
		{filepath.Join("usr", "local", "bin", "kubectl-wick"), true},
		{"kubectl-wick.exe", true},
		{"KUBECTL-WICK.EXE", true},
		{`C:\tools\kubectl-wick.exe`, true},
		{"wick", false},
		{"wick.exe", false},
		{filepath.Join("opt", "x", "kubectl-wickx"), false},
		{"kubectl-wick-other", false},
		{"kubectl-wick.exe.exe", false},
		{".exe", false},
	}
	for _, tt := range tests {
		if got := pluginMode(tt.arg0); got != tt.want {
			t.Errorf("pluginMode(%q) = %v, want %v", tt.arg0, got, tt.want)
		}
	}
}

// savePluginState restores the help text of every command after the test.
func savePluginState(t *testing.T) {
	t.Helper()
	longs := map[*cobra.Command]string{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		longs[c] = c.Long
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
	annotations := maps.Clone(rootCmd.Annotations)
	t.Cleanup(func() {
		for c, long := range longs {
			c.Long = long
		}
		rootCmd.Annotations = annotations
	})
}

func helpText(t *testing.T, c *cobra.Command) string {
	t.Helper()
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	t.Cleanup(func() { rootCmd.SetOut(nil) })
	if err := c.Help(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func flagNames(c *cobra.Command) []string {
	var names []string
	c.Flags().VisitAll(func(f *pflag.Flag) { names = append(names, f.Name) })
	return names
}

func TestUsePluginName_Help(t *testing.T) {
	savePluginState(t)
	commands := []*cobra.Command{rootCmd, runCmd, proxyCmd, versionCmd, hookCmd, hookClaudeCodeCmd, hookInstallCmd}
	flagsBefore := map[*cobra.Command][]string{}
	namesBefore := map[*cobra.Command]string{}
	for _, c := range commands {
		flagsBefore[c] = flagNames(c)
		namesBefore[c] = c.Name()
	}

	usePluginName(rootCmd)

	want := map[*cobra.Command][]string{
		rootCmd: {
			"  kubectl wick [file...] [flags]",
			"  kubectl wick [command]",
			"  cat logs.txt | kubectl wick\n",
			"  kubectl wick logs.txt config.yaml",
			`Use "kubectl wick [command] --help"`,
		},
		runCmd: {
			"  kubectl wick run [flags] -- AGENT [ARG...]",
			"  kubectl wick run --context staging -- claude",
			"kubectl wick run exits with the exit code of the agent",
		},
		proxyCmd: {
			"  kubectl wick proxy [flags]",
			"  kubectl wick proxy --context staging",
			"the same proxy as kubectl wick run and",
			"kubectl wick proxy --explain prints",
		},
		versionCmd: {"  kubectl wick version"},
		hookCmd: {
			"  kubectl wick hook install       print",
			"  kubectl wick hook claude-code   run",
		},
		hookClaudeCodeCmd: {"Usage:\n  kubectl wick hook claude-code", "  kubectl wick hook install"},
		hookInstallCmd:    {"Usage:\n  kubectl wick hook install"},
	}
	for c, lines := range want {
		help := helpText(t, c)
		for _, line := range lines {
			if !strings.Contains(help, line) {
				t.Errorf("%s help does not contain %q:\n%s", c.Name(), line, help)
			}
		}
		for _, line := range strings.Split(help, "\n") {
			if strings.HasPrefix(line, "  wick") || strings.HasPrefix(line, "wick ") || strings.Contains(line, "kubectl kubectl") {
				t.Errorf("%s help has line %q", c.Name(), line)
			}
		}
	}

	for _, c := range commands {
		if got := flagNames(c); !slices.Equal(got, flagsBefore[c]) {
			t.Errorf("%s flags = %v, want %v", namesBefore[c], got, flagsBefore[c])
		}
		if c.Name() != namesBefore[c] {
			t.Errorf("command name = %q, want %q", c.Name(), namesBefore[c])
		}
	}
}

func TestHelp_NotPlugin(t *testing.T) {
	help := helpText(t, runCmd)
	if !strings.Contains(help, "  wick run [flags] -- AGENT [ARG...]") {
		t.Errorf("run help does not use the wick name:\n%s", help)
	}
	if strings.Contains(help, "kubectl wick") {
		t.Errorf("run help names the plugin:\n%s", help)
	}
}
