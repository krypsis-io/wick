package detect

import (
	"embed"
	"fmt"
	"math"
	"regexp"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

//go:embed patterns/gitleaks.toml patterns/wick.toml
var embeddedPatterns embed.FS

// embeddedRuleFiles are loaded in order: the upstream gitleaks rules, then
// wick's own rules, which cover log-redaction gaps gitleaks does not target.
var embeddedRuleFiles = []string{"patterns/gitleaks.toml", "patterns/wick.toml"}

// gitleaksConfig is the top-level TOML structure.
type gitleaksConfig struct {
	Title     string         `toml:"title"`
	Rules     []gitleaksRule `toml:"rules"`
	Allowlist *gitleaksAllow `toml:"allowlist"`
}

type gitleaksRule struct {
	ID          string          `toml:"id"`
	Description string          `toml:"description"`
	Regex       string          `toml:"regex"`
	Keywords    []string        `toml:"keywords"`
	Entropy     float64         `toml:"entropy"`
	SecretGroup int             `toml:"secretGroup"`
	Path        string          `toml:"path"`
	Allowlists  []gitleaksAllow `toml:"allowlists"`
}

type gitleaksAllow struct {
	Description string   `toml:"description"`
	Paths       []string `toml:"paths"`
	Regexes     []string `toml:"regexes"`
	StopWords   []string `toml:"stopwords"`
	RegexTarget string   `toml:"regexTarget"`
	Condition   string   `toml:"condition"`
}

// SecretRule is a compiled, ready-to-match secret detection rule.
type SecretRule struct {
	ID          string
	Description string
	Regex       *regexp.Regexp
	Keywords    []string // lowercase
	Entropy     float64
	SecretGroup int
	Allowlists  []compiledAllow
	// Multiline is true when the raw regex source contains \s or \n — a heuristic
	// targeting patterns like PEM key blocks that span multiple lines. This is
	// intentionally imprecise: "[^\s]" is a false positive; patterns relying on \r,
	// (?s)/dotall flags, or literal whitespace are false negatives.
	Multiline bool
}

type compiledAllow struct {
	Regexes     []*regexp.Regexp
	StopWords   []string
	RegexTarget string // "line" or "match"
	Condition   string // "AND" or "OR"
}

// LoadSecretRules parses the embedded rule files and returns compiled rules.
func LoadSecretRules() ([]SecretRule, error) {
	var rules []SecretRule
	for _, name := range embeddedRuleFiles {
		data, err := embeddedPatterns.ReadFile(name)
		if err != nil {
			return nil, err
		}
		parsed, err := parseGitleaksTOML(data)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", name, err)
		}
		rules = append(rules, parsed...)
	}
	return rules, nil
}

// LoadSecretRulesFromBytes parses a gitleaks-compatible TOML and returns compiled rules.
func LoadSecretRulesFromBytes(data []byte) ([]SecretRule, error) {
	return parseGitleaksTOML(data)
}

func parseGitleaksTOML(data []byte) ([]SecretRule, error) {
	var cfg gitleaksConfig
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	// The top-level [allowlist] applies globally to every rule; compile it once
	// and append it to each rule's effective allowlist. Only its regexes and
	// stopwords affect content scanning (paths apply to file-based scanning,
	// which this package does not do).
	var globalAllow *compiledAllow
	if cfg.Allowlist != nil {
		ga := compileAllow(*cfg.Allowlist)
		globalAllow = &ga
	}

	rules := make([]SecretRule, 0, len(cfg.Rules))
	for _, raw := range cfg.Rules {
		if raw.Regex == "" {
			// Path-only rules (e.g., pkcs12-file) don't match content.
			continue
		}
		re, err := regexp.Compile(raw.Regex)
		if err != nil {
			// Skip rules with invalid regexes rather than failing entirely.
			continue
		}

		keywords := make([]string, len(raw.Keywords))
		for i, kw := range raw.Keywords {
			keywords[i] = strings.ToLower(kw)
		}

		var allows []compiledAllow
		for _, a := range raw.Allowlists {
			allows = append(allows, compileAllow(a))
		}
		if globalAllow != nil {
			allows = append(allows, *globalAllow)
		}

		rules = append(rules, SecretRule{
			ID:          raw.ID,
			Description: raw.Description,
			Regex:       re,
			Keywords:    keywords,
			Entropy:     raw.Entropy,
			SecretGroup: raw.SecretGroup,
			Allowlists:  allows,
			Multiline:   strings.Contains(raw.Regex, `\s`) || strings.Contains(raw.Regex, `\n`),
		})
	}
	return rules, nil
}

// compileAllow compiles a raw gitleaks allowlist into its matchable form.
// Regexes that fail to compile are skipped so one bad entry does not discard
// the rest of the allowlist.
//
// wick scans streams, not files, so two kinds of gitleaks allowlist compile to
// an empty allowlist that never matches. An AND allowlist with paths needs a
// file path to match. A regexTarget = "line" allowlist would let other text on
// the same line suppress a real secret.
func compileAllow(a gitleaksAllow) compiledAllow {
	if a.RegexTarget == "line" || (strings.EqualFold(a.Condition, "AND") && len(a.Paths) > 0) {
		return compiledAllow{}
	}
	ca := compiledAllow{
		StopWords:   a.StopWords,
		RegexTarget: a.RegexTarget,
		Condition:   a.Condition,
	}
	for _, r := range a.Regexes {
		if compiled, err := regexp.Compile(r); err == nil {
			ca.Regexes = append(ca.Regexes, compiled)
		}
	}
	return ca
}

// shannonEntropy calculates the Shannon entropy of a string.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int)
	for _, c := range s {
		freq[c]++
	}
	length := float64(len([]rune(s)))
	var entropy float64
	for _, count := range freq {
		p := float64(count) / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// matchSecretRules runs all secret rules against a single line and returns findings.
func matchSecretRules(rules []SecretRule, line string, lineNum int) []Finding {
	lower := strings.ToLower(line)
	var findings []Finding

	for i := range rules {
		rule := &rules[i]

		// Keyword pre-filter: skip if none of the rule's keywords appear.
		if len(rule.Keywords) > 0 {
			found := false
			for _, kw := range rule.Keywords {
				if strings.Contains(lower, kw) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}

		matches := rule.Regex.FindAllStringSubmatchIndex(line, -1)
		for _, match := range matches {
			if f, ok := resolveMatch(rule, line, line, match, lineNum); ok {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// isAllowed reports whether any allowlist suppresses a finding. Targets mirror
// gitleaks: regexes run against the secret by default, the full regex match for
// RegexTarget == "match", or the line for RegexTarget == "line"; stopwords
// always run against the secret. compileAllow drops line-target allowlists
// from the rule files.
func isAllowed(allows []compiledAllow, line, fullMatch, secret string) bool {
	for _, a := range allows {
		target := secret
		switch a.RegexTarget {
		case "match":
			target = fullMatch
		case "line":
			target = line
		}

		if a.Condition == "AND" {
			allMatch := true
			for _, re := range a.Regexes {
				if !re.MatchString(target) {
					allMatch = false
					break
				}
			}
			if len(a.Regexes) > 0 && allMatch {
				return true
			}
		} else {
			// Default OR
			for _, re := range a.Regexes {
				if re.MatchString(target) {
					return true
				}
			}
		}

		for _, sw := range a.StopWords {
			if strings.Contains(strings.ToLower(secret), strings.ToLower(sw)) {
				return true
			}
		}
	}
	return false
}
