package agentproxy

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Request describes one API request from the agent, as the API server would
// classify it.
type Request struct {
	// Verb is get, list, watch, create, update, patch, delete or
	// deletecollection for a resource request, or proxy for the removed
	// /api/v1/proxy path form. For a non-resource request it is the lower-case
	// HTTP method.
	Verb string
	// IsResource is false for paths such as /version, /healthz and /apis.
	IsResource bool
	// Group is empty for the core group.
	Group       string
	Version     string
	Namespace   string
	Resource    string
	Subresource string
	Name        string
	// Path is the request path. The proxy forwards this same path.
	Path string
	// Method is the HTTP method. The API server gives a path with the watch
	// or proxy prefix that verb for every method, so the verb alone does not
	// show that a request is a read.
	Method string
	// DryRun is true when the query has a dryRun parameter. The API server
	// runs such a request without saving the result.
	DryRun bool
	// LabelSelector and FieldSelector hold every value of the labelSelector
	// and fieldSelector query parameters.
	LabelSelector []string
	FieldSelector []string
}

var (
	errPathNotClean  = errors.New("the request path is not in canonical form")
	errUnknownMethod = errors.New("the request method is not supported")
	errNoResource    = errors.New("the request path has no resource after watch or proxy")
)

var methodVerbs = map[string]string{
	http.MethodGet:    "get",
	http.MethodHead:   "get",
	http.MethodPost:   "create",
	http.MethodPut:    "update",
	http.MethodPatch:  "patch",
	http.MethodDelete: "delete",
}

// ParseRequest classifies a request from its method and URL. It returns an
// error for a path that the API server could read differently from the proxy:
// a path with empty, "." or ".." segments, or with escapes that change its
// meaning.
func ParseRequest(method string, u *url.URL) (*Request, error) {
	verb, ok := methodVerbs[method]
	if !ok {
		return nil, errUnknownMethod
	}
	// url.URL sets RawPath only when the escaped form is not the default
	// encoding of Path, for example for %2F.
	if u.RawPath != "" || !strings.HasPrefix(u.Path, "/") {
		return nil, errPathNotClean
	}
	query := u.Query()
	req := &Request{
		Verb:          strings.ToLower(method),
		Path:          u.Path,
		Method:        method,
		DryRun:        query.Has("dryRun"),
		LabelSelector: query["labelSelector"],
		FieldSelector: query["fieldSelector"],
	}
	if u.Path == "/" {
		return req, nil
	}
	parts := strings.Split(u.Path[1:], "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, errPathNotClean
		}
	}

	var group, version string
	switch {
	case parts[0] == "api" && len(parts) >= 3:
		version, parts = parts[1], parts[2:]
	case parts[0] == "apis" && len(parts) >= 4:
		group, version, parts = parts[1], parts[2], parts[3:]
	default:
		return req, nil
	}

	// /api/v1/watch/... is the deprecated watch form. /api/v1/proxy/... is a
	// proxy form that current API servers no longer serve. The API server
	// gives both forms the prefix as the verb for every method.
	prefixVerb := ""
	if parts[0] == "watch" || parts[0] == "proxy" {
		if len(parts) == 1 {
			// The API server rejects these paths too: the prefix needs a
			// resource after it.
			return nil, errNoResource
		}
		prefixVerb = parts[0]
		parts = parts[1:]
	}

	req.IsResource = true
	req.Verb = verb
	req.Group = group
	req.Version = version

	// /namespaces/NAME/RESOURCE/... is a namespaced request. A path that ends
	// at /namespaces/NAME, or continues with a subresource of the namespace
	// object, is a request for the namespaces resource itself.
	if parts[0] == "namespaces" && len(parts) > 1 {
		req.Namespace = parts[1]
		if len(parts) > 2 && parts[2] != "status" && parts[2] != "finalize" {
			parts = parts[2:]
		}
	}

	req.Resource = parts[0]
	if len(parts) >= 2 {
		req.Name = parts[1]
	}
	// In the proxy form, the segments after the name are the path of the
	// proxied request.
	if len(parts) >= 3 && prefixVerb != "proxy" {
		req.Subresource = parts[2]
	}

	switch {
	case prefixVerb != "":
		req.Verb = prefixVerb
	case req.Name == "" && verb == "get":
		req.Verb = "list"
		if isWatch(query) {
			req.Verb = "watch"
		}
	case req.Name == "" && verb == "delete":
		req.Verb = "deletecollection"
	}
	return req, nil
}

// isWatch follows the API server: any value of the watch parameter other than
// "false" or "0" starts a watch.
func isWatch(q url.Values) bool {
	values, ok := q["watch"]
	if !ok || len(values) == 0 {
		return false
	}
	switch strings.ToLower(values[0]) {
	case "false", "0":
		return false
	}
	return true
}

// cleanHeaders removes the headers that carry the agent's identity claims, so
// that only the identity from the user's kubeconfig reaches the API server. It
// also removes Accept-Encoding, so that the upstream transport decodes
// compressed bodies before the response stage reads them, and Range and
// If-Range, because the response stage rewrites every body and rejects a
// partial response.
func cleanHeaders(h http.Header) {
	for name := range h {
		lower := strings.ToLower(name)
		switch {
		case lower == "authorization", lower == "accept-encoding", lower == "range", lower == "if-range",
			strings.HasPrefix(lower, "impersonate-"):
			delete(h, name)
		}
	}
}

// rewriteAccept keeps the application/json media ranges of an Accept header
// with their parameters and order, and drops all other ranges. It returns
// application/json when no range is left.
//
// The API server splits Accept at every comma and ignores quotes, so this
// function does the same. A range with a quote or a backslash is dropped: a
// quoted value can hide a comma, and the API server would then see a second
// range, such as protobuf, that this function did not check.
func rewriteAccept(accept string) string {
	var kept []string
	for r := range strings.SplitSeq(accept, ",") {
		r = strings.TrimSpace(r)
		if strings.ContainsAny(r, `"\`) {
			continue
		}
		mediaType, _, _ := strings.Cut(r, ";")
		if strings.EqualFold(strings.TrimSpace(mediaType), "application/json") {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return "application/json"
	}
	return strings.Join(kept, ",")
}
