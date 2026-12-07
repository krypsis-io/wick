// Package cmd implements the wick CLI commands and flags.
package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	wick "github.com/krypsis-io/wick"
	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/internal/config"
	"github.com/krypsis-io/wick/internal/output"
	"github.com/krypsis-io/wick/redact"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	flagFiles     []string
	flagDir       string
	flagOut       string
	flagStyle     string
	flagFormat    string
	flagSummary   bool
	flagReport    bool
	flagUnsafe    bool
	flagTokenize  bool
	flagRehydrate bool
	flagKey       string
	flagTokenFile string
	flagForget    bool
)

var rootCmd = &cobra.Command{
	Use:   "wick [file...]",
	Short: "Fast, zero-config secret and PII redaction for any text stream",
	Long: `Wick detects and redacts secrets and PII from any text stream.
Pipe anything through it, or pass files directly:
  cat logs.txt | wick
  wick logs.txt config.yaml

Redaction is best-effort: wick finds only what its rules describe.
Review the output before you share it.`,
	SilenceUsage:  true,
	SilenceErrors: true,
	Args:          cobra.ArbitraryArgs,
	RunE:          run,
}

func init() {
	rootCmd.Flags().StringSliceVar(&flagFiles, "file", nil, "input file(s) to redact")
	rootCmd.Flags().StringVar(&flagDir, "dir", "", "directory of files to redact")
	rootCmd.Flags().StringVar(&flagOut, "out", "", "output directory for --dir mode")
	rootCmd.Flags().StringVar(&flagStyle, "style", "", "redaction style: redacted, stars, hash, or custom=\"...\"")
	rootCmd.Flags().StringVar(&flagFormat, "format", "", "output format: text, json")
	rootCmd.Flags().BoolVar(&flagSummary, "summary", false, "print redaction summary to stderr")
	rootCmd.Flags().BoolVar(&flagReport, "report", false, "print detailed per-finding report to stderr (values masked)")
	rootCmd.Flags().BoolVar(&flagUnsafe, "report-unsafe", false, "like --report, but print the raw matched values (exposes secrets on stderr)")
	rootCmd.Flags().BoolVar(&flagTokenize, "tokenize", false, "redact with reversible tokens and write an encrypted token map")
	rootCmd.Flags().BoolVar(&flagRehydrate, "rehydrate", false, "restore original values from a token map")
	rootCmd.Flags().StringVar(&flagKey, "key", "", "base64-encoded AES-256 key for --tokenize / --rehydrate (default: $WICK_KEY, then the system keychain)")
	rootCmd.Flags().StringVar(&flagTokenFile, "token-file", "", "path to the encrypted token map (default: ~/.local/state/wick/tokens.enc, or %LOCALAPPDATA%\\wick\\tokens.enc on Windows)")
	rootCmd.Flags().BoolVar(&flagForget, "forget", false, "delete the token map and its key from the system keychain")
}

var errFindingsPresent = errors.New("findings present")

const maxStdinBytes = 10 * 1024 * 1024

type runOptions struct {
	dir   string
	files []string
	out   string
}

// Execute runs the root command.
func Execute() {
	if pluginMode(os.Args[0]) {
		usePluginName(rootCmd)
	}
	err := rootCmd.Execute()
	var exit *exitError
	if err != nil && !errors.Is(err, errFindingsPresent) && !errors.As(err, &exit) {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(exitCode(err))
}

// exitCode follows grep: 0 when nothing was redacted, 1 when something was
// redacted, and 2 on error. wick run exits with the code of the agent.
func exitCode(err error) int {
	var exit *exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.code
	case errors.Is(err, errFindingsPresent):
		return 1
	default:
		return 2
	}
}

func run(_ *cobra.Command, args []string) error {
	// Positional arguments are treated as input files, alongside any --file
	// flags. Build a local slice rather than mutating package-level flag state.
	files := append(append([]string(nil), flagFiles...), args...)

	if err := validateRunFlags(files); err != nil {
		return err
	}

	if flagForget {
		return runForget()
	}

	// Rehydrate is a separate mode: read stdin, restore originals, done.
	if flagRehydrate {
		return runRehydrate(files)
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// Tokenize mode: use reversible token replacer instead of normal style.
	if flagTokenize {
		return runTokenize(cfg, files)
	}

	baseReplacer, err := resolveReplacer(cfg)
	if err != nil {
		return err
	}
	// Apply per-pattern replacement overrides from custom patterns.
	replacer := applyPerPatternReplacements(baseReplacer, cfg.CustomPatterns)

	detector, err := newDetector(cfg)
	if err != nil {
		return err
	}

	outputFormat, err := resolveFormat(cfg)
	if err != nil {
		return err
	}

	opts := runOptions{
		dir:   flagDir,
		files: files,
		out:   flagOut,
	}

	foundCount, err := executeRunMode(opts, detector, replacer, outputFormat)
	// Print before the error check: a later file can fail after earlier ones
	// were already redacted and written out.
	stderrNotifier().Notify(foundCount > 0)
	if err != nil {
		return err
	}

	if foundCount > 0 {
		return errFindingsPresent
	}
	return nil
}

func runTokenize(cfg *config.Config, files []string) error {
	input, err := readInput(files)
	if err != nil {
		return err
	}

	path, err := tokenFilePath()
	if err != nil {
		return err
	}
	unlock, err := lockTokenMap(path)
	if err != nil {
		return err
	}
	defer unlock()

	mapExists, err := fileExists(path)
	if err != nil {
		return err
	}
	if !mapExists && flagTokenFile == "" {
		legacy, err := fileExists(legacyTokenFile)
		if err != nil {
			return err
		}
		if legacy {
			return fmt.Errorf("%s is in the current directory: to add to it, pass --token-file %s and --key; to start a new token map at %s, delete it", legacyTokenFile, legacyTokenFile, path)
		}
	}
	keyStr, keychainErr := lookupKey(path)
	if keyStr == "" {
		if mapExists {
			return fmt.Errorf("%s exists, but no key was found: pass --key or set %s, or run wick --forget to delete it", path, keyEnv)
		}
		if keyStr, err = newKey(path, keychainErr); err != nil {
			return err
		}
	}

	key, err := wick.DecodeKey(keyStr)
	if err != nil {
		return err
	}
	existing, exists, err := loadTokenMap(key, path)
	if err != nil {
		return fmt.Errorf("%w: to start a new token map, run wick --forget or pass --token-file", err)
	}

	var opts []wick.Option
	if cfg.RulesFile != "" {
		opts = append(opts, wick.WithRulesFile(cfg.RulesFile))
	}
	if len(cfg.DisableRules) > 0 {
		opts = append(opts, wick.WithDisabledRules(cfg.DisableRules))
	}
	if len(cfg.CustomPatterns) > 0 {
		opts = append(opts, wick.WithCustomPatterns(cfg.CustomPatterns))
	}
	if len(cfg.Allowlist) > 0 {
		opts = append(opts, wick.WithAllowlist(cfg.Allowlist))
	}
	if len(cfg.Blocklist) > 0 {
		opts = append(opts, wick.WithBlocklist(blocklistToCustomPatterns(cfg.Blocklist)))
	}

	if exists {
		opts = append(opts, wick.WithTokenMap(existing))
	}

	redacted, tm, err := wick.Dehydrate(input, opts...)
	if err != nil {
		return err
	}

	if err := wick.SaveTokenMap(tm, key, path); err != nil {
		return err
	}
	if !mapExists {
		fmt.Fprintf(os.Stderr, "wick: new token map at %s\n", path)
	}
	stderrNotifier().Notify(redacted != input)

	fmt.Print(redacted)
	if redacted != input {
		return errFindingsPresent
	}
	return nil
}

// stderrNotifier returns the notifier for the best-effort notice. Color is
// off when NO_COLOR is set or TERM is dumb.
func stderrNotifier() output.Notifier {
	tty := term.IsTerminal(int(os.Stderr.Fd()))
	return output.Notifier{
		Out:      os.Stderr,
		Terminal: tty,
		Color:    tty && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb",
		Marker:   output.NoticeMarkerPath(),
	}
}

func runRehydrate(files []string) error {
	path, err := tokenFilePath()
	if err != nil {
		return err
	}
	exists, err := fileExists(path)
	if err != nil {
		return err
	}
	if !exists {
		if legacy, _ := fileExists(legacyTokenFile); flagTokenFile == "" && legacy {
			return fmt.Errorf("no token map at %s: to use the token map in the current directory, pass --token-file %s", path, legacyTokenFile)
		}
		return fmt.Errorf("no token map at %s: run wick --tokenize first", path)
	}
	keyStr, keychainErr := lookupKey(path)
	if keyStr == "" {
		if keychainErr != nil {
			return fmt.Errorf("no key: cannot use the system keychain (%v): pass --key or set %s", keychainErr, keyEnv)
		}
		return fmt.Errorf("no key: pass --key or set %s", keyEnv)
	}

	key, err := wick.DecodeKey(keyStr)
	if err != nil {
		return err
	}

	input, err := readInput(files)
	if err != nil {
		return err
	}

	tm, err := wick.LoadTokenMap(key, path)
	if err != nil {
		return err
	}

	restored, err := wick.Rehydrate(input, tm)
	if err != nil {
		return err
	}

	if unknown := wick.UnknownTokens(input, tm); len(unknown) > 0 {
		noun := "tokens are"
		if len(unknown) == 1 {
			noun = "token is"
		}
		fmt.Fprintf(os.Stderr, "wick: %d %s not in the token map: %s\n", len(unknown), noun, strings.Join(unknown, ", "))
	}
	fmt.Print(restored)
	return nil
}

// readInput returns the contents of files, joined in order, or stdin when
// files is empty.
func readInput(files []string) (string, error) {
	if len(files) == 0 {
		return readStdin()
	}
	var b strings.Builder
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			return "", fmt.Errorf("reading %s: %w", f, err)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a regular file", f)
		}
		file, err := os.Open(f)
		if err != nil {
			return "", fmt.Errorf("reading %s: %w", f, err)
		}
		_, err = io.Copy(&b, io.LimitReader(file, int64(maxStdinBytes-b.Len())+1))
		_ = file.Close()
		if err != nil {
			return "", fmt.Errorf("reading %s: %w", f, err)
		}
		if b.Len() > maxStdinBytes {
			return "", fmt.Errorf("input exceeds maximum size of %d bytes", maxStdinBytes)
		}
	}
	return b.String(), nil
}

func readStdin() (string, error) {
	stat, err := os.Stdin.Stat()
	if err != nil {
		return "", fmt.Errorf("stdin: %w", err)
	}
	if (stat.Mode() & os.ModeCharDevice) != 0 {
		return "", fmt.Errorf("no input: pipe data to wick, pass a file, or use --dir")
	}
	reader := io.LimitReader(os.Stdin, maxStdinBytes+1)
	data, err := io.ReadAll(reader)
	if err != nil {
		return "", fmt.Errorf("reading stdin: %w", err)
	}
	if len(data) > maxStdinBytes {
		return "", fmt.Errorf("stdin exceeds maximum size of %d bytes", maxStdinBytes)
	}
	return string(data), nil
}

func validateRunFlags(files []string) error {
	if flagTokenize && flagRehydrate {
		return fmt.Errorf("--tokenize and --rehydrate are mutually exclusive")
	}
	if flagForget && (flagTokenize || flagRehydrate || len(files) > 0 || flagDir != "") {
		return fmt.Errorf("--forget cannot be combined with input or other modes")
	}
	if mode := tokenMode(); mode != "" {
		if flagDir != "" {
			return fmt.Errorf("%s does not support --dir: pass files or pipe input", mode)
		}
		for _, f := range []struct {
			name string
			set  bool
		}{
			{"--format", flagFormat != ""},
			{"--style", flagStyle != ""},
			{"--summary", flagSummary},
			{"--report", flagReport},
			{"--report-unsafe", flagUnsafe},
			{"--key", flagForget && flagKey != ""},
		} {
			if f.set {
				return fmt.Errorf("%s cannot be combined with %s", f.name, mode)
			}
		}
	} else {
		if flagKey != "" {
			return fmt.Errorf("--key is only valid with --tokenize or --rehydrate")
		}
		if flagTokenFile != "" {
			return fmt.Errorf("--token-file is only valid with --tokenize, --rehydrate, or --forget")
		}
	}
	if flagDir != "" && len(files) > 0 {
		return fmt.Errorf("--dir cannot be combined with file arguments or --file")
	}
	if flagOut != "" && flagDir == "" {
		return fmt.Errorf("--out is only valid with --dir")
	}
	return nil
}

// tokenMode returns the name of the token map flag that is set, or "".
func tokenMode() string {
	switch {
	case flagTokenize:
		return "--tokenize"
	case flagRehydrate:
		return "--rehydrate"
	case flagForget:
		return "--forget"
	}
	return ""
}

// blocklistToCustomPatterns converts config blocklist entries into always-detect
// custom patterns, mapping each entry's Category to Name and Pattern to Regex.
func blocklistToCustomPatterns(blocklist []config.BlocklistEntry) []detect.CustomPattern {
	patterns := make([]detect.CustomPattern, 0, len(blocklist))
	for _, b := range blocklist {
		patterns = append(patterns, detect.CustomPattern{
			Name:  b.Category,
			Regex: b.Pattern,
		})
	}
	return patterns
}

func newDetector(cfg *config.Config) (*detect.Detector, error) {
	detector, err := detect.New()
	if err != nil {
		return nil, fmt.Errorf("detector: %w", err)
	}

	if cfg.RulesFile != "" {
		if err := detector.AddRulesFile(cfg.RulesFile); err != nil {
			return nil, fmt.Errorf("rules_file: %w", err)
		}
	}

	if len(cfg.DisableRules) > 0 {
		detector.DisableRules(cfg.DisableRules)
	}

	// Merge custom patterns and blocklist entries.
	var allPatterns []detect.CustomPattern
	allPatterns = append(allPatterns, cfg.CustomPatterns...)
	allPatterns = append(allPatterns, blocklistToCustomPatterns(cfg.Blocklist)...)
	if len(allPatterns) > 0 {
		if err := detector.SetCustomPatterns(allPatterns); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
	}

	if len(cfg.Allowlist) > 0 {
		if err := detector.SetAllowlist(cfg.Allowlist); err != nil {
			return nil, fmt.Errorf("config allowlist: %w", err)
		}
	}

	return detector, nil
}

func executeRunMode(opts runOptions, detector *detect.Detector, replacer redact.Replacer, outputFormat string) (int, error) {
	switch {
	case opts.dir != "":
		return executeDirMode(detector, replacer, opts.dir, opts.out, outputFormat)
	case len(opts.files) > 0:
		return processFiles(opts.files, detector, replacer, outputFormat)
	default:
		return processStdin(detector, replacer, outputFormat)
	}
}

func executeDirMode(detector *detect.Detector, replacer redact.Replacer, dir, out, outputFormat string) (int, error) {
	if out == "" {
		return 0, fmt.Errorf("--out is required with --dir")
	}
	if outputFormat == "json" {
		return 0, fmt.Errorf("--format json is not supported with --dir")
	}
	return processDir(dir, out, detector, replacer, outputFormat)
}

func processStdin(detector *detect.Detector, replacer redact.Replacer, outputFormat string) (int, error) {
	data, err := readStdin()
	if err != nil {
		return 0, err
	}
	return processInput(data, detector, replacer, outputFormat)
}

func processInput(input string, d *detect.Detector, replacer redact.Replacer, outputFmt string) (int, error) {
	redacted, findings, err := format.ProcessStrict(input, d, replacer)
	if err != nil {
		fmt.Println(format.RedactionFailed)
		return 0, err
	}

	if outputFmt == "json" {
		jsonOut, err := output.JSON(redacted, findings)
		if err != nil {
			return 0, err
		}
		fmt.Println(jsonOut)
	} else {
		// format.Process already redacted the text; for TTY colorization
		// we re-process from the original input.
		fmt.Print(output.Terminal(input, redacted, findings, replacer))
	}

	if flagSummary {
		output.Summary(os.Stderr, findings)
	}
	if flagReport || flagUnsafe {
		output.Report(os.Stderr, findings, flagUnsafe)
	}

	return len(findings), nil
}

func processFiles(files []string, d *detect.Detector, replacer redact.Replacer, outputFmt string) (int, error) {
	total := 0
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			return total, fmt.Errorf("reading %s: %w", f, err)
		}
		if !info.Mode().IsRegular() {
			return total, fmt.Errorf("%s is not a regular file", f)
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return total, fmt.Errorf("reading %s: %w", f, err)
		}
		n, err := processInput(string(data), d, replacer, outputFmt)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func processDir(dir, outDir string, d *detect.Detector, replacer redact.Replacer, _ string) (int, error) {
	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return 0, fmt.Errorf("resolving dir path: %w", err)
	}
	outAbs, err := filepath.Abs(outDir)
	if err != nil {
		return 0, fmt.Errorf("resolving out path: %w", err)
	}
	if outAbs == dirAbs || strings.HasPrefix(outAbs, dirAbs+string(os.PathSeparator)) {
		return 0, fmt.Errorf("--out must not be inside --dir (would recurse into output)")
	}

	total := 0
	var failed []string
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("reading %s: %w", path, err)
		}

		relPath, err := filepath.Rel(dir, path)
		if err != nil {
			return fmt.Errorf("computing relative path for %s: %w", path, err)
		}
		outPath := filepath.Join(outDir, relPath)

		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}

		redacted, findings, perr := format.ProcessStrict(string(data), d, replacer)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", relPath, perr)
			failed = append(failed, relPath)
		}
		total += len(findings)

		if err := os.WriteFile(outPath, []byte(redacted), info.Mode()); err != nil {
			return fmt.Errorf("writing %s: %w", outPath, err)
		}

		if flagSummary && len(findings) > 0 {
			fmt.Fprintf(os.Stderr, "%s: ", relPath)
			output.Summary(os.Stderr, findings)
		}
		return nil
	})
	if err == nil && len(failed) > 0 {
		err = fmt.Errorf("could not redact %d file(s): %s", len(failed), strings.Join(failed, ", "))
	}
	return total, err
}

func resolveReplacer(cfg *config.Config) (redact.Replacer, error) {
	s := cfg.Style
	if flagStyle != "" {
		s = flagStyle
	}
	switch {
	case s == "" || s == "redacted":
		return redact.Redacted, nil
	case s == "stars":
		return redact.Stars, nil
	case s == "hash":
		return redact.Hash, nil
	case strings.HasPrefix(s, "custom="):
		return redact.Custom(strings.TrimPrefix(s, "custom=")), nil
	default:
		return nil, fmt.Errorf("unknown style %q: use redacted, stars, hash, or custom=\"...\"", s)
	}
}

func applyPerPatternReplacements(base redact.Replacer, patterns []detect.CustomPattern) redact.Replacer {
	overrides := make(map[string]string)
	for _, p := range patterns {
		if p.Replacement != "" {
			overrides[p.Name] = p.Replacement
		}
	}
	return redact.PerRule(base, overrides)
}

func resolveFormat(cfg *config.Config) (string, error) {
	f := cfg.Format
	if flagFormat != "" {
		f = flagFormat
	}
	switch f {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	default:
		return "", fmt.Errorf("unknown format %q: use text or json", f)
	}
}
