package agentproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// UpstreamOptions selects the kubeconfig entry that the proxy uses to reach
// the API server. Empty fields take the kubeconfig defaults.
type UpstreamOptions struct {
	Kubeconfig string
	Context    string
	Cluster    string
	User       string
}

// Upstream is the authenticated path to the API server.
type Upstream struct {
	// Transport adds the user's credentials to each request.
	Transport http.RoundTripper
	// URL is the API server address, with any path prefix.
	URL *url.URL
	// Context and Cluster are the kubeconfig names in use.
	Context string
	Cluster string
}

// NewUpstream loads the kubeconfig and builds the transport. It does not
// contact the API server and does not run an exec plugin.
func NewUpstream(opts UpstreamOptions) (*Upstream, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = opts.Kubeconfig
	overrides := &clientcmd.ConfigOverrides{CurrentContext: opts.Context}
	overrides.Context.Cluster = opts.Cluster
	overrides.Context.AuthInfo = opts.User
	clientConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)

	restConfig, err := clientConfig.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}

	tls := restConfig.TLSClientConfig
	defaultTLS := tls.Insecure || tls.CAFile != "" || len(tls.CAData) > 0 ||
		tls.CertFile != "" || len(tls.CertData) > 0
	serverURL, _, err := rest.DefaultServerURL(restConfig.Host, "", schema.GroupVersion{}, defaultTLS)
	if err != nil {
		return nil, fmt.Errorf("parse the API server address: %w", err)
	}

	// client-go applies this wrapper first, so the mark sits directly on the
	// network transport, inside the bearer and exec plugin wrappers.
	restConfig.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &networkMark{next: rt}
	})
	transport, err := rest.TransportFor(restConfig)
	if err != nil {
		return nil, fmt.Errorf("build the upstream transport: %w", err)
	}

	up := &Upstream{Transport: transport, URL: serverURL}
	if raw, err := clientConfig.RawConfig(); err == nil {
		up.Context = opts.Context
		if up.Context == "" {
			up.Context = raw.CurrentContext
		}
		up.Cluster = opts.Cluster
		if kctx, ok := raw.Contexts[up.Context]; ok && up.Cluster == "" {
			up.Cluster = kctx.Cluster
		}
	}
	return up, nil
}

// flow is the state of one proxied request. The session puts it in the
// request context.
type flow struct {
	request *Request
	// reachedNetwork is true when the request passed every credential
	// wrapper and went to the network transport.
	reachedNetwork atomic.Bool
}

type flowKey struct{}

func flowFrom(ctx context.Context) *flow {
	f, _ := ctx.Value(flowKey{}).(*flow)
	return f
}

// unreachableError is an error from the network transport: dial, TLS or a
// broken connection.
type unreachableError struct{ err error }

func (e *unreachableError) Error() string { return e.err.Error() }
func (e *unreachableError) Unwrap() error { return e.err }

// responseError is an error from the response stage.
type responseError struct{ err error }

func (e *responseError) Error() string { return e.err.Error() }
func (e *responseError) Unwrap() error { return e.err }

const loginFailedMessage = "wick: upstream login failed: the kubeconfig credentials could not be obtained"

type networkMark struct{ next http.RoundTripper }

func (m *networkMark) RoundTrip(r *http.Request) (*http.Response, error) {
	if f := flowFrom(r.Context()); f != nil {
		f.reachedNetwork.Store(true)
	}
	resp, err := m.next.RoundTrip(r)
	if err != nil {
		return nil, &unreachableError{err: err}
	}
	return resp, nil
}

// upstreamErrorStatus maps a failed upstream request to the status and
// message that the proxy returns. The login failure message is fixed text,
// because the client-go error can quote the standard output of an exec plugin
// that exits with 0 and prints a credential that does not decode.
func upstreamErrorStatus(r *http.Request, err error, redact func(string) string) (code int, reason, message string) {
	var unreachable *unreachableError
	var response *responseError
	f := flowFrom(r.Context())
	switch {
	case errors.As(err, &unreachable):
		return http.StatusBadGateway, "", "wick: the upstream API server is unreachable: " + redact(err.Error())
	case errors.As(err, &response):
		return http.StatusBadGateway, "", "wick: the upstream response was not accepted: " + redact(err.Error())
	case f != nil && !f.reachedNetwork.Load():
		// The request stopped in a credential wrapper, before the network.
		return http.StatusUnauthorized, "Unauthorized", loginFailedMessage
	default:
		return http.StatusBadGateway, "", "wick: the upstream request failed: " + redact(err.Error())
	}
}
