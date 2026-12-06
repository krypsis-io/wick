package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/spf13/cobra"
)

var runFlags proxyFlags

var runCmd = &cobra.Command{
	Use:   "run [flags] -- AGENT [ARG...]",
	Short: "Run an AI agent with its Kubernetes access through a redacting proxy",
	Long: `Run starts a local proxy in front of the Kubernetes API server and runs
the agent with a kubeconfig that points at the proxy. The proxy allows reads
only, and redacts Secret data, environment values, logs and other responses
before the agent sees them.

  wick run --context staging -- claude

The proxy is a guardrail, not a sandbox. The agent runs as your user, so it
can still use your real kubeconfig or a cloud CLI.

wick run exits with the exit code of the agent, or 2 when wick fails.`,
	Args: cobra.ArbitraryArgs,
	RunE: func(_ *cobra.Command, args []string) error {
		return runAgentCommand(runFlags, args, os.Stdin, os.Stdout, os.Stderr)
	},
}

func init() {
	runFlags.register(runCmd)
	// The flags after the agent name belong to the agent.
	runCmd.Flags().SetInterspersed(false)
	rootCmd.AddCommand(runCmd)
}

func runAgentCommand(f proxyFlags, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if err := platformError(goos); err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New("wick: name the agent to run: wick run [flags] -- AGENT [ARG...]")
	}
	if err := f.validate(); err != nil {
		return err
	}
	// wick run exists to start the command that the user names after --. The
	// arguments come from the user's own command line, not from the agent.
	cmd := exec.Command(args[0], args[1:]...) // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	if cmd.Err != nil {
		return wickError(fmt.Errorf("cannot find the agent: %w", cmd.Err))
	}

	sigs, stop := notifySignals()
	defer stop()
	a, err := startWithSignals(f, sigs, stderr)
	if err != nil {
		return err
	}

	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.Env = a.env(os.Environ())
	code, runErr := runAgent(cmd, sigs, a.session.Done())
	closeErr := a.close()
	if cmd.Process == nil {
		return wickError(errors.Join(fmt.Errorf("cannot start the agent: %w", runErr), closeErr))
	}
	a.summary(stderr)
	switch {
	case runErr != nil:
		if closeErr != nil {
			_, _ = fmt.Fprintln(stderr, closeErr)
		}
		return runErr
	case closeErr != nil:
		return closeErr
	case code != 0:
		return &exitError{code: code}
	}
	return nil
}
