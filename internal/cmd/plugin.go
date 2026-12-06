package cmd

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

const pluginName = "kubectl wick"

// pluginMode reports whether the binary runs as the kubectl plugin, that is,
// under the name kubectl-wick or kubectl-wick.exe.
func pluginMode(arg0 string) bool {
	// filepath.Base does not split on backslashes outside Windows.
	base := filepath.Base(strings.ReplaceAll(arg0, `\`, "/"))
	if len(base) > len(".exe") && strings.EqualFold(base[len(base)-len(".exe"):], ".exe") {
		base = base[:len(base)-len(".exe")]
	}
	return strings.EqualFold(base, "kubectl-wick")
}

// usePluginName changes the help text of root and its subcommands to read
// "kubectl wick" instead of "wick". Command names, flags and behavior do
// not change.
func usePluginName(root *cobra.Command) {
	if root.Annotations == nil {
		root.Annotations = map[string]string{}
	}
	root.Annotations[cobra.CommandDisplayNameAnnotation] = pluginName
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.Long = pluginHelp(c.Long)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

var (
	// An example line in a help text is indented by two spaces.
	exampleLine = regexp.MustCompile(`(?m)^  wick\b`)
	pipedWick   = regexp.MustCompile(`(?m)\| wick$`)
	agentCmd    = regexp.MustCompile(`(^|[^\w-])wick (run|proxy)\b`)
)

// pluginHelp rewrites the examples and the names of the agent commands in a
// help text.
func pluginHelp(s string) string {
	// The agent command names go first. The example rule would otherwise
	// leave "kubectl wick run", and the name rule would change it again.
	s = agentCmd.ReplaceAllString(s, "${1}"+pluginName+" $2")
	s = exampleLine.ReplaceAllString(s, "  "+pluginName)
	return pipedWick.ReplaceAllString(s, "| "+pluginName)
}
