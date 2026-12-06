package agentproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/transport"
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
	// Namespace is the namespace of the context, or empty when the context
	// sets none.
	Namespace string
	// marked is true when Transport has the network mark inside its
	// credential wrappers, as the transport from NewUpstream does.
	marked bool
}

// NewUpstream loads the kubeconfig and builds the transport. It does not
// contact the API server and does not run an exec plugin.
func NewUpstream(opts UpstreamOptions) (*Upstream, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = opts.Kubeconfig
	overrides := &clientcmd.ConfigOverrides{CurrentContext: opts.Context}
	overrides.Context.Cluster = opts.Cluster
	overrides.Context.AuthInfo = opts.User
	// The deferred loading config falls back to the in-cluster service
	// account when it finds no kubeconfig. The proxy must use only the
	// identity that the user named, so it loads the kubeconfig directly.
	raw, err := rules.Load()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	if len(raw.Contexts) == 0 {
		return nil, errors.New("load kubeconfig: no kubeconfig with a context was found")
	}
	clientConfig := clientcmd.NewNonInteractiveClientConfig(*raw, opts.Context, overrides, rules)

	restConfig, err := clientConfig.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}

	tlsCfg := restConfig.TLSClientConfig
	defaultTLS := tlsCfg.Insecure || tlsCfg.CAFile != "" || len(tlsCfg.CAData) > 0 ||
		tlsCfg.CertFile != "" || len(tlsCfg.CertData) > 0
	serverURL, _, err := rest.DefaultServerURL(restConfig.Host, "", schema.GroupVersion{}, defaultTLS)
	if err != nil {
		return nil, fmt.Errorf("parse the API server address: %w", err)
	}

	// client-go applies this wrapper first, so the mark sits directly on the
	// network transport, inside the bearer and exec plugin wrappers.
	restConfig.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return &networkMark{next: rt}
	})
	transportConfig, err := restConfig.TransportConfig()
	if err != nil {
		return nil, fmt.Errorf("build the upstream transport: %w", err)
	}
	// An exec plugin also runs from the TLS handshake, when the server asks
	// for a client certificate and the cached credential has expired. That
	// call is inside the network transport, so its error gets fixed text here.
	if holder := transportConfig.TLS.GetCertHolder; holder != nil && holder.GetCert != nil {
		getCert := holder.GetCert
		transportConfig.TLS.GetCertHolder = &transport.GetCertHolder{
			GetCert: func() (*tls.Certificate, error) {
				cert, err := getCert()
				if err != nil {
					return nil, errCredentials
				}
				return cert, nil
			},
		}
	}
	roundTripper, err := transport.New(transportConfig)
	if err != nil {
		return nil, fmt.Errorf("build the upstream transport: %w", err)
	}

	up := &Upstream{Transport: roundTripper, URL: serverURL, marked: true}
	if raw, err := clientConfig.RawConfig(); err == nil {
		up.Context = opts.Context
		if up.Context == "" {
			up.Context = raw.CurrentContext
		}
		up.Cluster = opts.Cluster
		if kctx, ok := raw.Contexts[up.Context]; ok {
			if up.Cluster == "" {
				up.Cluster = kctx.Cluster
			}
			up.Namespace = kctx.Namespace
		}
	}
	return up, nil
}

// flow is the state of one proxied request. The session puts it in the
// request context.
type flow struct {
	request *Request
	// marked is true when the upstream transport sets reachedNetwork.
	marked bool
	// accept is the rewritten Accept header for the upstream request.
	accept string
	// reachedNetwork is true when the request passed every credential
	// wrapper and went to the network transport.
	reachedNetwork atomic.Bool
	// redacted counts the values that the response stage replaced.
	redacted atomic.Int64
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

// errCredentials replaces the error of a credential callback that fails
// during the TLS handshake.
var errCredentials = errors.New("the kubeconfig credentials could not be obtained")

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
	case errors.Is(err, errCredentials):
		return http.StatusUnauthorized, "Unauthorized", loginFailedMessage
	case errors.As(err, &unreachable):
		return http.StatusBadGateway, "", "wick: the upstream API server is unreachable: " + redact(err.Error())
	case errors.As(err, &response):
		return http.StatusBadGateway, "", "wick: the upstream response was not accepted: " + redact(err.Error())
	case f != nil && f.marked && !f.reachedNetwork.Load():
		// The request stopped in a credential wrapper, before the network.
		return http.StatusUnauthorized, "Unauthorized", loginFailedMessage
	default:
		return http.StatusBadGateway, "", "wick: the upstream request failed: " + redact(err.Error())
	}
}
