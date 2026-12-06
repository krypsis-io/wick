package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/krypsis-io/wick/internal/agentproxy"
)

// identityTimeout leaves time for a kubeconfig exec plugin to ask the user
// to log in.
const identityTimeout = 2 * time.Minute

type resourceAttributes struct {
	Verb     string `json:"verb"`
	Group    string `json:"group,omitempty"`
	Resource string `json:"resource"`
}

// checkIdentity warns on w when the identity of the upstream can read
// Secrets in all namespaces or has cluster-admin access. It sends
// SelfSubjectAccessReview requests as raw JSON. It never stops the session.
func checkIdentity(ctx context.Context, up *agentproxy.Upstream, w io.Writer) {
	ctx, cancel := context.WithTimeout(ctx, identityTimeout)
	defer cancel()
	client := &http.Client{Transport: up.Transport}
	ask := func(attrs resourceAttributes) (bool, error) { return accessReview(ctx, client, up, attrs) }

	const advice = "The proxy masks Secret data, but an agent that uses your real kubeconfig is not limited. For agent sessions, use an identity that cannot read Secrets."
	admin, err := ask(resourceAttributes{Verb: "*", Group: "*", Resource: "*"})
	if err != nil {
		_, _ = fmt.Fprintf(w, "wick: warning: cannot check the access of the identity: %v\n", err)
		return
	}
	if admin {
		_, _ = fmt.Fprintf(w, "wick: warning: the identity of context %q has cluster-admin access. %s\n", up.Context, advice)
		return
	}
	for _, verb := range []string{"list", "get"} {
		allowed, err := ask(resourceAttributes{Verb: verb, Resource: "secrets"})
		if err != nil {
			_, _ = fmt.Fprintf(w, "wick: warning: cannot check the access of the identity: %v\n", err)
			return
		}
		if allowed {
			_, _ = fmt.Fprintf(w, "wick: warning: the identity of context %q can read Secrets in all namespaces. %s\n", up.Context, advice)
			return
		}
	}
}

// accessReview asks the API server whether the identity may do attrs in all
// namespaces. The error text is fixed, because a transport error can quote
// the output of a kubeconfig exec plugin.
func accessReview(ctx context.Context, client *http.Client, up *agentproxy.Upstream, attrs resourceAttributes) (bool, error) {
	body, err := json.Marshal(map[string]any{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SelfSubjectAccessReview",
		"spec":       map[string]any{"resourceAttributes": attrs},
	})
	if err != nil {
		return false, err
	}
	target := *up.URL
	target.Path = strings.TrimSuffix(target.Path, "/") + "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
	target.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, errors.New("the request was stopped")
		}
		return false, errors.New("the API server cannot be reached, or the kubeconfig credentials cannot be obtained")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("the API server returned status %d", resp.StatusCode)
	}
	var review struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&review); err != nil {
		return false, errors.New("the API server returned a response that is not an access review")
	}
	return review.Status.Allowed, nil
}
