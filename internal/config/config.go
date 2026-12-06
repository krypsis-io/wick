// Package config handles loading and merging wick configuration files.
package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/krypsis-io/wick/detect"
	"gopkg.in/yaml.v3"
)

// Config represents the merged configuration from all sources.
type Config struct {
	Style          string                  `yaml:"style"`
	CustomPatterns []detect.CustomPattern  `yaml:"patterns"`
	Format         string                  `yaml:"format"`
	Allowlist      []detect.AllowlistEntry `yaml:"allowlist"`
	Blocklist      []BlocklistEntry        `yaml:"blocklist"`
	RulesFile      string                  `yaml:"rules_file"`
	DisableRules   []string                `yaml:"disable_rules"`
}

// BlocklistEntry defines a pattern that is always redacted, even if not matched
// by built-in rules. It is compiled as a custom detection pattern.
type BlocklistEntry struct {
	Pattern  string `yaml:"pattern"`
	Category string `yaml:"category,omitempty"`
	Reason   string `yaml:"reason,omitempty"`
}

// Load reads configuration from global (~/.config/wick/config.yaml) and
// project (.wick.yaml) config files, merging them with project overriding global.
func Load() (*Config, error) {
	cfg := &Config{
		Style: "redacted",
	}

	// Global config.
	home, err := os.UserHomeDir()
	if err == nil {
		globalPath := filepath.Join(home, ".config", "wick", "config.yaml")
		if err := loadFile(globalPath, cfg); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}

	// Project config (walk up from cwd to find .wick.yaml).
	// Unmarshal into a temp struct and merge so slices are appended, not replaced.
	projectPath := findProjectConfig()
	if projectPath != "" {
		var proj Config
		if err := loadFile(projectPath, &proj); err != nil {
			return nil, err
		}
		if proj.Style != "" {
			cfg.Style = proj.Style
		}
		if proj.Format != "" {
			cfg.Format = proj.Format
		}
		cfg.CustomPatterns = append(cfg.CustomPatterns, proj.CustomPatterns...)
		cfg.Allowlist = append(cfg.Allowlist, proj.Allowlist...)
		cfg.Blocklist = append(cfg.Blocklist, proj.Blocklist...)
		if proj.RulesFile != "" {
			cfg.RulesFile = proj.RulesFile
		}
		cfg.DisableRules = append(cfg.DisableRules, proj.DisableRules...)
	}

	return cfg, nil
}

// ProxyOptions holds the settings that the agent policy controls.
type ProxyOptions struct {
	// RedactIPs is true when the agent policy turns the ipv4 and ipv6 rules on.
	RedactIPs bool
	// Mode names the caller in notices. It defaults to "proxy mode".
	Mode string
}

// LoadProxy reads configuration for the agent proxy. A process that the proxy
// does not trust can edit the project file (.wick.yaml), so that file can only
// add detection:
//
//   - The global file (~/.config/wick/config.yaml) applies in full.
//   - Only patterns and blocklist are read from the project file. A pattern's
//     replacement is dropped, so its matches get the standard placeholder.
//   - A project pattern or blocklist category that has the name of a global
//     pattern with a replacement is renamed.
//   - The kubernetes-secret rule is never disabled.
//   - The ipv4 and ipv6 rules are disabled unless opts.RedactIPs is set.
//   - The style is always redacted. The hash style gives the same unkeyed
//     placeholder for the same value, so an agent could confirm a guess of a
//     weak value.
//
// LoadProxy writes one line to notice for each setting that it ignores. A nil
// notice discards the lines.
func LoadProxy(opts ProxyOptions, notice io.Writer) (*Config, error) {
	if notice == nil {
		notice = io.Discard
	}
	mode := opts.Mode
	if mode == "" {
		mode = "proxy mode"
	}
	cfg := &Config{
		Style: "redacted",
	}

	home, err := os.UserHomeDir()
	if err == nil {
		globalPath := filepath.Join(home, ".config", "wick", "config.yaml")
		if err := loadFile(globalPath, cfg); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}

	if projectPath := findProjectConfig(); projectPath != "" {
		if err := mergeProxyProject(cfg, projectPath, mode, notice); err != nil {
			return nil, err
		}
	}

	if cfg.Style != "redacted" && cfg.Style != "" {
		_, _ = fmt.Fprintf(notice, "wick: %s ignores style %q and uses [REDACTED]\n", mode, cfg.Style)
	}
	cfg.Style = "redacted"

	if slices.Contains(cfg.DisableRules, detect.KubernetesSecretRuleID) {
		cfg.DisableRules = slices.DeleteFunc(cfg.DisableRules, func(id string) bool {
			return id == detect.KubernetesSecretRuleID
		})
		_, _ = fmt.Fprintf(notice, "wick: %s ignores %s in disable_rules\n", mode, detect.KubernetesSecretRuleID)
	}

	if !opts.RedactIPs {
		for _, id := range []string{"ipv4", "ipv6"} {
			if !slices.Contains(cfg.DisableRules, id) {
				cfg.DisableRules = append(cfg.DisableRules, id)
			}
		}
	}

	return cfg, nil
}

const projectNameSuffix = "-project"

// mergeProxyProject appends the patterns and blocklist of the project file at
// path to cfg, and reports every other setting in the file to notice.
func mergeProxyProject(cfg *Config, path, mode string, notice io.Writer) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var proj Config
	if err := yaml.Unmarshal(data, &proj); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var keys map[string]yaml.Node
	if err := yaml.Unmarshal(data, &keys); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	var ignored []string
	for key := range keys {
		if key != "patterns" && key != "blocklist" {
			ignored = append(ignored, key)
		}
	}
	sort.Strings(ignored)
	if len(ignored) > 0 {
		_, _ = fmt.Fprintf(notice, "wick: %s ignores %s in %s\n", mode, strings.Join(ignored, ", "), path)
	}

	hadReplacement := false
	for i := range proj.CustomPatterns {
		if proj.CustomPatterns[i].Replacement != "" {
			hadReplacement = true
			proj.CustomPatterns[i].Replacement = ""
		}
	}
	if hadReplacement {
		_, _ = fmt.Fprintf(notice, "wick: %s ignores replacement in patterns of %s\n", mode, path)
	}

	// Replacements are applied by pattern name, and a blocklist category becomes
	// a pattern name. A project entry that kept the name of a global pattern
	// would take that pattern's replacement.
	reserved := make(map[string]bool)
	for _, p := range cfg.CustomPatterns {
		if p.Replacement != "" {
			reserved[p.Name] = true
		}
	}
	var renamed []string
	rename := func(name string) string {
		if !reserved[name] {
			return name
		}
		renamed = append(renamed, name)
		for reserved[name] {
			name += projectNameSuffix
		}
		return name
	}
	for i := range proj.CustomPatterns {
		proj.CustomPatterns[i].Name = rename(proj.CustomPatterns[i].Name)
	}
	for i := range proj.Blocklist {
		proj.Blocklist[i].Category = rename(proj.Blocklist[i].Category)
	}
	if len(renamed) > 0 {
		sort.Strings(renamed)
		renamed = slices.Compact(renamed)
		_, _ = fmt.Fprintf(notice, "wick: %s renames %s in %s because a global pattern with a replacement has the same name\n", mode, strings.Join(renamed, ", "), path)
	}

	cfg.CustomPatterns = append(cfg.CustomPatterns, proj.CustomPatterns...)
	cfg.Blocklist = append(cfg.Blocklist, proj.Blocklist...)
	return nil
}

func loadFile(path string, cfg *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, cfg)
}

func findProjectConfig() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		candidate := filepath.Join(dir, ".wick.yaml")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}
