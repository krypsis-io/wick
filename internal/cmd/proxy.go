package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/krypsis-io/wick/internal/agentproxy"
)

var (
	proxyFlagSet proxyFlags
	proxyExplain bool
)

var proxyCmd = &cobra.Command{
	Use:   "proxy [flags]",
	Short: "Run the redacting Kubernetes proxy for an agent that starts some other way",
	Long: `Proxy starts the same proxy as wick run and keeps it running until you
press Ctrl-C. It prints the KUBECONFIG and KUBECACHEDIR values to give to the
agent. The files are removed when the proxy stops.

  wick proxy --context staging

wick proxy --explain prints the agent policy and exits.`,
	Args: cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		return runProxyCommand(proxyFlagSet, proxyExplain, os.Stdout, os.Stderr)
	},
}

func init() {
	proxyFlagSet.register(proxyCmd)
	proxyCmd.Flags().BoolVar(&proxyExplain, "explain", false, "print the agent policy and exit")
	rootCmd.AddCommand(proxyCmd)
}

func runProxyCommand(f proxyFlags, explain bool, stdout, stderr io.Writer) error {
	if err := platformError(goos); err != nil {
		return err
	}
	if err := f.validate(); err != nil {
		return err
	}
	if explain {
		policy, err := agentproxy.LoadPolicy()
		if err != nil {
			return wickError(err)
		}
		return wickError(policy.Explain(stdout))
	}

	sigs, stop := notifySignals()
	defer stop()
	a, err := startWithSignals(f, sigs, stderr)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "wick: the proxy for context %q listens on %s\n", a.upstream.Context, a.session.Addr())
	_, _ = fmt.Fprintln(stderr, "wick: give the agent these environment variables:")
	_, _ = fmt.Fprintf(stdout, "export KUBECONFIG=%s\nexport KUBECACHEDIR=%s\n", shellQuote(a.kubeconfig), shellQuote(a.cacheDir))
	_, _ = fmt.Fprintln(stderr, "wick: press Ctrl-C to stop the proxy")

	stopped := false
	select {
	case <-sigs:
	case <-a.session.Done():
		stopped = true
	}
	closeErr := a.close()
	a.summary(stderr)
	if stopped {
		return errProxyStopped
	}
	return closeErr
}
