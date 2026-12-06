package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/krypsis-io/wick/detect"
)

// writeConfigs points the home directory and the working directory at temp
// dirs, and writes the global and project config files. An empty string skips
// that file. It returns the path of the project file.
func writeConfigs(t *testing.T, global, project string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if global != "" {
		dir := filepath.Join(home, ".config", "wick")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(global), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	repo := t.TempDir()
	projectPath := filepath.Join(repo, ".wick.yaml")
	if project != "" {
		if err := os.WriteFile(projectPath, []byte(project), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(repo, "sub")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	return projectPath
}

const globalConfig = `style: stars
format: json
rules_file: global-rules.toml
patterns:
  - name: global-pattern
    regex: "GLOBAL-\\d+"
    replacement: "[GLOBAL]"
allowlist:
  - pattern: global-allowed
blocklist:
  - pattern: "global-blocked"
    category: global-block
disable_rules:
  - email
`

const projectConfig = `style: hash
format: text
rules_file: project-rules.toml
patterns:
  - name: project-pattern
    regex: "PROJECT-\\d+"
    replacement: "[PROJECT]"
allowlist:
  - pattern: project-allowed
blocklist:
  - pattern: "project-blocked"
    category: project-block
disable_rules:
  - phone
  - kubernetes-secret
unknown_key: 1
`

func TestLoadMergesGlobalAndProject(t *testing.T) {
	writeConfigs(t, globalConfig, projectConfig)

	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		Style:     "hash",
		Format:    "text",
		RulesFile: "project-rules.toml",
		CustomPatterns: []detect.CustomPattern{
			{Name: "global-pattern", Regex: `GLOBAL-\d+`, Replacement: "[GLOBAL]"},
			{Name: "project-pattern", Regex: `PROJECT-\d+`, Replacement: "[PROJECT]"},
		},
		Allowlist: []detect.AllowlistEntry{{Pattern: "global-allowed"}, {Pattern: "project-allowed"}},
		Blocklist: []BlocklistEntry{
			{Pattern: "global-blocked", Category: "global-block"},
			{Pattern: "project-blocked", Category: "project-block"},
		},
		DisableRules: []string{"email", "phone", "kubernetes-secret"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load() =\n%+v\nwant\n%+v", got, want)
	}
}

func TestLoadDefaultsWithoutFiles(t *testing.T) {
	writeConfigs(t, "", "")

	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := (&Config{Style: "redacted"}); !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %+v, want %+v", got, want)
	}
}

func TestLoadProxyUsesOnlyPatternsAndBlocklist(t *testing.T) {
	projectPath := writeConfigs(t, globalConfig, projectConfig)

	var notice bytes.Buffer
	got, err := LoadProxy(ProxyOptions{RedactIPs: true}, &notice)
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		Style:     "redacted",
		Format:    "json",
		RulesFile: "global-rules.toml",
		CustomPatterns: []detect.CustomPattern{
			{Name: "global-pattern", Regex: `GLOBAL-\d+`, Replacement: "[GLOBAL]"},
			{Name: "project-pattern", Regex: `PROJECT-\d+`},
		},
		Allowlist: []detect.AllowlistEntry{{Pattern: "global-allowed"}},
		Blocklist: []BlocklistEntry{
			{Pattern: "global-blocked", Category: "global-block"},
			{Pattern: "project-blocked", Category: "project-block"},
		},
		DisableRules: []string{"email"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("LoadProxy() =\n%+v\nwant\n%+v", got, want)
	}

	wantNotice := "wick: proxy mode ignores allowlist, disable_rules, format, rules_file, style, unknown_key in " + projectPath + "\n" +
		"wick: proxy mode ignores replacement in patterns of " + projectPath + "\n" +
		"wick: proxy mode ignores style \"stars\" and uses [REDACTED]\n"
	if notice.String() != wantNotice {
		t.Errorf("notice =\n%s\nwant\n%s", notice.String(), wantNotice)
	}
}

func TestLoadProxyNoNoticeForCleanFile(t *testing.T) {
	tests := []struct {
		name    string
		project string
	}{
		{"no project file", ""},
		{"only patterns and blocklist", "patterns:\n  - name: p\n    regex: \"P-\\\\d+\"\nblocklist:\n  - pattern: blocked\n"},
		{"comments only", "# nothing set\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeConfigs(t, "", tt.project)

			var notice bytes.Buffer
			if _, err := LoadProxy(ProxyOptions{}, &notice); err != nil {
				t.Fatal(err)
			}
			if notice.Len() != 0 {
				t.Errorf("notice = %q, want none", notice.String())
			}
		})
	}
}

func TestLoadProxyIgnoresGlobalStyle(t *testing.T) {
	for _, style := range []string{"hash", "stars", "custom=X"} {
		t.Run(style, func(t *testing.T) {
			writeConfigs(t, "style: \""+style+"\"\n", "")
			var notice bytes.Buffer
			cfg, err := LoadProxy(ProxyOptions{}, &notice)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Style != "redacted" {
				t.Errorf("Style = %q, want redacted", cfg.Style)
			}
			if want := "wick: proxy mode ignores style \"" + style + "\" and uses [REDACTED]\n"; notice.String() != want {
				t.Errorf("notice = %q, want %q", notice.String(), want)
			}
		})
	}
}

func TestLoadProxyAcceptsNilNotice(t *testing.T) {
	writeConfigs(t, "", projectConfig)

	if _, err := LoadProxy(ProxyOptions{}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestLoadProxyRejectsInvalidRepositoryFile(t *testing.T) {
	for _, project := range []string{"patterns: [unclosed\n", "- a\n- b\n", "patterns: text\n"} {
		projectPath := writeConfigs(t, "", project)

		_, err := LoadProxy(ProxyOptions{}, nil)
		if err == nil {
			t.Fatalf("LoadProxy() with project file %q: no error", project)
		}
		if !strings.Contains(err.Error(), projectPath) {
			t.Errorf("error %q does not name %s", err, projectPath)
		}
	}
}

func TestLoadProxyClearsRepositoryReplacement(t *testing.T) {
	projectPath := writeConfigs(t, "", "patterns:\n  - name: p\n    regex: \"P-\\\\d+\"\n    replacement: \"P-1\"\n")

	var notice bytes.Buffer
	got, err := LoadProxy(ProxyOptions{}, &notice)
	if err != nil {
		t.Fatal(err)
	}
	want := []detect.CustomPattern{{Name: "p", Regex: `P-\d+`}}
	if !reflect.DeepEqual(got.CustomPatterns, want) {
		t.Errorf("CustomPatterns = %+v, want %+v", got.CustomPatterns, want)
	}
	if wantNotice := "wick: proxy mode ignores replacement in patterns of " + projectPath + "\n"; notice.String() != wantNotice {
		t.Errorf("notice = %q, want %q", notice.String(), wantNotice)
	}
}

func TestLoadProxyRenamesRepositoryNamesThatHaveAGlobalReplacement(t *testing.T) {
	global := "patterns:\n" +
		"  - name: shared\n    regex: \"G-\\\\d+\"\n    replacement: \"[GLOBAL]\"\n" +
		"  - name: shared-project\n    regex: \"H-\\\\d+\"\n    replacement: \"[OTHER]\"\n" +
		"  - name: plain\n    regex: \"I-\\\\d+\"\n"
	project := "patterns:\n" +
		"  - name: shared\n    regex: \"P-\\\\d+\"\n" +
		"  - name: plain\n    regex: \"Q-\\\\d+\"\n" +
		"blocklist:\n  - pattern: blocked\n    category: shared\n"
	projectPath := writeConfigs(t, global, project)

	var notice bytes.Buffer
	got, err := LoadProxy(ProxyOptions{}, &notice)
	if err != nil {
		t.Fatal(err)
	}
	want := []detect.CustomPattern{
		{Name: "shared", Regex: `G-\d+`, Replacement: "[GLOBAL]"},
		{Name: "shared-project", Regex: `H-\d+`, Replacement: "[OTHER]"},
		{Name: "plain", Regex: `I-\d+`},
		{Name: "shared-project-project", Regex: `P-\d+`},
		{Name: "plain", Regex: `Q-\d+`},
	}
	if !reflect.DeepEqual(got.CustomPatterns, want) {
		t.Errorf("CustomPatterns = %+v, want %+v", got.CustomPatterns, want)
	}
	wantBlocklist := []BlocklistEntry{{Pattern: "blocked", Category: "shared-project-project"}}
	if !reflect.DeepEqual(got.Blocklist, wantBlocklist) {
		t.Errorf("Blocklist = %+v, want %+v", got.Blocklist, wantBlocklist)
	}
	wantNotice := "wick: proxy mode renames shared in " + projectPath + " because a global pattern with a replacement has the same name\n"
	if notice.String() != wantNotice {
		t.Errorf("notice = %q, want %q", notice.String(), wantNotice)
	}
}

func TestLoadProxyKeepsSecretMasking(t *testing.T) {
	writeConfigs(t,
		"disable_rules: [email, kubernetes-secret]\n",
		"disable_rules: [kubernetes-secret]\n")

	var notice bytes.Buffer
	got, err := LoadProxy(ProxyOptions{RedactIPs: true}, &notice)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"email"}; !reflect.DeepEqual(got.DisableRules, want) {
		t.Errorf("DisableRules = %v, want %v", got.DisableRules, want)
	}
	if want := "wick: proxy mode ignores kubernetes-secret in disable_rules\n"; !strings.HasSuffix(notice.String(), want) {
		t.Errorf("notice = %q, want suffix %q", notice.String(), want)
	}
}

func TestLoadProxyIPRules(t *testing.T) {
	t.Run("off by default", func(t *testing.T) {
		writeConfigs(t, "disable_rules: [ipv4]\n", "")

		got, err := LoadProxy(ProxyOptions{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"ipv4", "ipv6"}; !reflect.DeepEqual(got.DisableRules, want) {
			t.Errorf("DisableRules = %v, want %v", got.DisableRules, want)
		}
	})

	t.Run("on when the policy turns them on", func(t *testing.T) {
		writeConfigs(t, "", "")

		got, err := LoadProxy(ProxyOptions{RedactIPs: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(got.DisableRules, "ipv4") || slices.Contains(got.DisableRules, "ipv6") {
			t.Errorf("DisableRules = %v, want no IP rules", got.DisableRules)
		}
	})

	t.Run("the global file can still turn them off", func(t *testing.T) {
		writeConfigs(t, "disable_rules: [ipv6]\n", "")

		got, err := LoadProxy(ProxyOptions{RedactIPs: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"ipv6"}; !reflect.DeepEqual(got.DisableRules, want) {
			t.Errorf("DisableRules = %v, want %v", got.DisableRules, want)
		}
	})
}
