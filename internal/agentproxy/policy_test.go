package agentproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func parseTarget(t *testing.T, method, target string) *Request {
	t.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRequest(method, u)
	if err != nil {
		t.Fatalf("ParseRequest(%s %s): %v", method, target, err)
	}
	return r
}

func mustPolicy(t *testing.T, yamlText string) *Policy {
	t.Helper()
	p, err := parsePolicy([]byte(yamlText))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type policyCase struct {
	method, target string
	allow          bool
	// message is a part of the 403 text of a denied request.
	message string
}

func runPolicyCases(t *testing.T, p *Policy, cases []policyCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			checkDecision(t, p.Decide(parseTarget(t, c.method, c.target)), c.allow, c.message)
		})
	}
}

func checkDecision(t *testing.T, d Decision, allow bool, message string) {
	t.Helper()
	if d.Allow != allow {
		t.Fatalf("Allow = %v, want %v (message %q)", d.Allow, allow, d.Message)
	}
	if allow {
		return
	}
	if !strings.HasPrefix(d.Message, "wick: ") {
		t.Errorf("message %q does not start with %q", d.Message, "wick: ")
	}
	if message == "" {
		t.Fatal("the test case for a denied request has no message")
	}
	if !strings.Contains(d.Message, message) {
		t.Errorf("message = %q, want it to contain %q", d.Message, message)
	}
}

// The fixture holds requests that kubectl v1.34.1 and Helm v4.3.2 sent to a
// kind cluster through a recording proxy.
func TestPolicyRecordedRequests(t *testing.T) {
	data, err := os.ReadFile("testdata/kubectl_requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Command string `json:"command"`
		Method  string `json:"method"`
		Path    string `json:"path"`
		Want    string `json:"want"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	p := BuiltinPolicy()
	// decided maps "command|method|path without query" to the decision.
	decided := map[string]bool{}
	sawDryRunAll := false
	for _, c := range cases {
		t.Run(c.Command+" "+c.Method+" "+c.Path, func(t *testing.T) {
			if c.Want != "allow" && c.Want != "deny" {
				t.Fatalf("want = %q", c.Want)
			}
			r := parseTarget(t, c.Method, c.Path)
			d := p.Decide(r)
			checkDecision(t, d, c.Want == "allow", c.Message)
			decided[c.Command+"|"+c.Method+"|"+r.Path] = d.Allow
			if strings.Contains(c.Path, "dryRun=All") {
				sawDryRunAll = true
				if d.Allow || !strings.Contains(d.Message, "dry-run") {
					t.Errorf("a dryRun=All request got %+v", d)
				}
			}
		})
	}
	if !sawDryRunAll {
		t.Error("the fixture has no dryRun=All request")
	}
	for key, want := range map[string]bool{
		"kubectl auth can-i get pods|POST|/apis/authorization.k8s.io/v1/selfsubjectaccessreviews": true,
		"kubectl auth can-i --list|POST|/apis/authorization.k8s.io/v1/selfsubjectrulesreviews":    true,
		"kubectl auth whoami|POST|/apis/authentication.k8s.io/v1/selfsubjectreviews":              true,
		"kubectl get --raw /healthz|GET|/healthz":                                                 true,
		"kubectl get --raw /metrics|GET|/metrics":                                                 false,
		"kubectl get pods -A|GET|/api/v1/pods":                                                    true,
		"kubectl get secret db -o yaml|GET|/api/v1/namespaces/default/secrets/db":                 true,
		"kubectl logs -f web|GET|/api/v1/namespaces/default/pods/web/log":                         true,
		"kubectl explain pods|GET|/openapi/v3/api/v1":                                             true,
		"kubectl exec web -- true|GET|/api/v1/namespaces/default/pods/web/exec":                   false,
		"helm list|GET|/api/v1/namespaces/default/secrets":                                        false,
	} {
		got, ok := decided[key]
		if !ok {
			t.Errorf("the fixture has no request %q", key)
		} else if got != want {
			t.Errorf("%s: Allow = %v, want %v", key, got, want)
		}
	}
}

func TestPolicyVerbs(t *testing.T) {
	const readOnly = "the proxy is read-only"
	runPolicyCases(t, BuiltinPolicy(), []policyCase{
		{"GET", "/api/v1/namespaces/payments/pods/web", true, ""},
		{"HEAD", "/api/v1/namespaces/payments/pods/web", true, ""},
		{"GET", "/api/v1/namespaces/payments/pods", true, ""},
		{"GET", "/api/v1/pods", true, ""},
		{"GET", "/api/v1/namespaces/payments/pods?watch=true", true, ""},
		{"GET", "/api/v1/watch/namespaces/payments/pods", true, ""},
		{"GET", "/apis/apps/v1/namespaces/payments/deployments/api/scale", true, ""},
		{"GET", "/api/v1/namespaces/payments/pods/web/log?follow=true", true, ""},
		{"GET", "/apis/example.test/v1/widgets", true, ""},

		{"POST", "/api/v1/namespaces/payments/pods", false, "create is denied by agent policy: " + readOnly},
		{"PUT", "/api/v1/namespaces/payments/pods/web", false, "update is denied by agent policy: " + readOnly},
		{"PATCH", "/api/v1/namespaces/payments/pods/web", false, "patch is denied by agent policy: " + readOnly},
		{"DELETE", "/api/v1/namespaces/payments/pods/web", false, "delete is denied by agent policy: " + readOnly},
		{"DELETE", "/api/v1/namespaces/payments/pods", false, "deletecollection is denied by agent policy: " + readOnly},
		{"PUT", "/api/v1/namespaces/payments/finalize", false, readOnly},
		{"POST", "/api/v1/namespaces/payments/pods/web/eviction", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", false, readOnly},
		{"POST", "/apis/authentication.k8s.io/v1/tokenreviews", false, readOnly},

		// The API server gives these paths the watch verb for every method.
		{"POST", "/api/v1/watch/pods", false, "POST requests are denied by agent policy: " + readOnly},
		{"DELETE", "/api/v1/watch/namespaces/payments/pods", false, "DELETE requests are denied by agent policy: " + readOnly},
		{"PUT", "/apis/metrics.k8s.io/v1beta1/watch/pods", false, "PUT requests are denied by agent policy: " + readOnly},
	})
}

func TestPolicyDeniesRequestsThatTheParserCannotProduce(t *testing.T) {
	p := BuiltinPolicy()
	for _, r := range []*Request{
		nil,
		{},
		{Verb: "get", IsResource: true, Resource: "pods"},
		{Verb: "watch", IsResource: true, Resource: "pods", Method: "POST"},
		{Verb: "connect", IsResource: true, Resource: "pods", Method: "GET"},
		{Verb: "get", Path: "/version"},
		{Verb: "get", Path: "/version", Method: "get"},
	} {
		if d := p.Decide(r); d.Allow {
			t.Errorf("Decide(%+v) allows the request", r)
		}
	}
}

func TestPolicyDryRun(t *testing.T) {
	const message = "dry-run requests are denied by agent policy"
	runPolicyCases(t, BuiltinPolicy(), []policyCase{
		{"POST", "/api/v1/namespaces/payments/pods?dryRun=All", false, message},
		{"PATCH", "/api/v1/namespaces/payments/pods/web?dryRun=All", false, message},
		{"PUT", "/api/v1/namespaces/payments/pods/web?dryRun=All", false, message},
		{"DELETE", "/api/v1/namespaces/payments/pods/web?dryRun=All", false, message},
		{"DELETE", "/api/v1/namespaces/payments/pods?dryRun=All", false, message},
		{"POST", "/api/v1/namespaces/payments/pods?dryRun=", false, message},
		{"POST", "/api/v1/namespaces/payments/pods?dryRun", false, message},
		{"POST", "/api/v1/namespaces/payments/pods?dryRun=All&dryRun=x", false, message},
		{"POST", "/api/v1/namespaces/payments/pods?fieldManager=x&dryRun=All", false, message},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews?dryRun=All", false, message},
		{"GET", "/api/v1/namespaces/payments/pods?dryRun=All", false, message},
		{"GET", "/version?dryRun=All", false, message},
	})
}

func TestPolicyBuiltinDenies(t *testing.T) {
	var cases []policyCase
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		for _, prefix := range []string{"/api/v1", "/apis/example.test/v1", "/api/v1/watch", "/apis/example.test/v2/watch"} {
			cases = append(cases,
				policyCase{method, prefix + "/namespaces/payments/pods/web/exec?command=sh", false, "wick: pods/exec is denied by agent policy"},
				policyCase{method, prefix + "/namespaces/payments/pods/web/attach", false, "wick: pods/attach is denied by agent policy"},
				policyCase{method, prefix + "/namespaces/payments/pods/web/portforward", false, "wick: pods/portforward is denied by agent policy"},
				policyCase{method, prefix + "/namespaces/payments/pods/web/proxy", false, "wick: */proxy is denied by agent policy"},
				policyCase{method, prefix + "/namespaces/payments/pods/web/proxy/admin/keys", false, "wick: */proxy is denied by agent policy"},
				policyCase{method, prefix + "/namespaces/payments/services/web:8080/proxy/metrics", false, "wick: */proxy is denied by agent policy"},
				policyCase{method, prefix + "/nodes/n1/proxy/logs/kubelet.log", false, "wick: */proxy is denied by agent policy"},
				policyCase{method, prefix + "/namespaces/payments/widgets/w/proxy", false, "wick: */proxy is denied by agent policy"},
				policyCase{method, prefix + "/namespaces/payments/serviceaccounts/default/token", false, "wick: serviceaccounts/token is denied by agent policy"},
				policyCase{method, prefix + "/certificatesigningrequests", false, "wick: certificatesigningrequests is denied by agent policy"},
				policyCase{method, prefix + "/certificatesigningrequests/c", false, "wick: certificatesigningrequests is denied by agent policy"},
				policyCase{method, prefix + "/certificatesigningrequests/c/approval", false, "wick: certificatesigningrequests is denied by agent policy"},
				policyCase{method, prefix + "/certificatesigningrequests/c/status", false, "wick: certificatesigningrequests is denied by agent policy"},
			)
		}
		cases = append(cases,
			policyCase{method, "/api/v1/proxy/nodes/n1/metrics", false, "wick: */proxy is denied by agent policy"},
			policyCase{method, "/api/v1/proxy/namespaces/payments/services/web/admin", false, "wick: */proxy is denied by agent policy"},
			policyCase{method, "/apis/example.test/v1/proxy/widgets", false, "wick: */proxy is denied by agent policy"},
			policyCase{method, "/api/v1/namespaces/payments/pods/web/EXEC", false, "wick: pods/exec is denied by agent policy"},
			policyCase{method, "/api/v1/namespaces/payments/Pods/web/Attach", false, "wick: pods/attach is denied by agent policy"},
		)
	}
	// The built-in denies come before the namespace rules, so a policy file
	// cannot change them.
	for _, p := range []*Policy{BuiltinPolicy(), mustPolicy(t, "namespaces:\n  allow: [payments]\n")} {
		runPolicyCases(t, p, cases)
	}

	runPolicyCases(t, BuiltinPolicy(), []policyCase{
		{"GET", "/api/v1/namespaces/payments/pods/exec", true, ""},
		{"GET", "/api/v1/namespaces/payments/pods/web/log", true, ""},
		{"GET", "/api/v1/namespaces/payments/serviceaccounts/default", true, ""},
		{"GET", "/api/v1/namespaces/payments/services/proxy", true, ""},
	})
}

func TestPolicyFileCannotRemoveBuiltinDenies(t *testing.T) {
	for _, text := range []string{
		"allow: [pods/exec]\n",
		"builtin_denies: []\n",
		"rules:\n  - allow: pods/exec\n",
		"namespaces:\n  allow: [payments]\n  exec: true\n",
		"read_only: false\n",
	} {
		if _, err := parsePolicy([]byte(text)); err == nil {
			t.Errorf("parsePolicy(%q) gave no error", text)
		}
	}
}

func TestPolicySelfReviews(t *testing.T) {
	const readOnly = "the proxy is read-only"
	runPolicyCases(t, BuiltinPolicy(), []policyCase{
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", true, ""},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", true, ""},
		{"POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", true, ""},
		{"POST", "/apis/authentication.k8s.io/v1beta1/selfsubjectreviews", true, ""},

		{"POST", "/apis/example.test/v1/selfsubjectaccessreviews", false, readOnly},
		{"POST", "/api/v1/selfsubjectaccessreviews", false, readOnly},
		{"POST", "/apis/authentication.k8s.io/v1/selfsubjectaccessreviews", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectreviews", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/namespaces/payments/selfsubjectaccessreviews", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/namespaces/payments/localsubjectaccessreviews", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", false, readOnly},
		{"PUT", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews/x", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews/x", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews/x/status", false, readOnly},
		{"DELETE", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/watch/selfsubjectaccessreviews", false, readOnly},
		{"POST", "/apis/authorization.k8s.io/v1/proxy/selfsubjectaccessreviews", false, "*/proxy"},
	})
	// The self reviews have no namespace, so they also pass when the policy
	// limits namespaces.
	runPolicyCases(t, mustPolicy(t, "namespaces:\n  allow: [payments]\n"), []policyCase{
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", true, ""},
		{"POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", true, ""},
	})
}

func TestPolicyHelm(t *testing.T) {
	const helm = "Helm is not supported through the agent proxy"
	q := url.QueryEscape
	runPolicyCases(t, BuiltinPolicy(), []policyCase{
		{"GET", "/api/v1/namespaces/payments/secrets/sh.helm.release.v1.web.v1", false, helm},
		{"GET", "/api/v1/namespaces/payments/configmaps/sh.helm.release.v1.web.v1", false, helm},
		{"PUT", "/api/v1/namespaces/payments/secrets/sh.helm.release.v1.web.v2", false, helm},
		{"DELETE", "/api/v1/namespaces/payments/secrets/sh.helm.release.v1.web.v1", false, helm},
		{"GET", "/api/v1/watch/namespaces/payments/secrets/sh.helm.release.v1.web.v1", false, helm},

		{"GET", "/api/v1/namespaces/payments/secrets?fieldSelector=" + q("metadata.name=sh.helm.release.v1.web.v1"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?fieldSelector=" + q("metadata.name==sh.helm.release.v1.web.v1"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?fieldSelector=" + q("metadata.name=web,metadata.name=sh.helm.release.v1.web.v1"), false, helm},
		{"GET", "/api/v1/secrets?watch=true&fieldSelector=" + q("type=helm.sh/release.v1,metadata.name=sh.helm.release.v1.web.v1"), false, helm},
		{"GET", "/api/v1/secrets?fieldSelector=" + q("metadata.name=db") + "&fieldSelector=" + q("metadata.name=sh.helm.release.v1.web.v1"), false, helm},
		{"GET", "/api/v1/secrets?fieldSelector=" + q(`metadata.name=sh.helm.release\.v1.web.v1`), false, helm},
		{"GET", "/api/v1/secrets?fieldSelector=" + q(`type=a\,b,metadata.name=sh.helm.release.v1.web.v1`), false, helm},

		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner=helm"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner==helm"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("name=web,owner=helm"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner=helm,status=deployed"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("name in (a,b), owner = helm"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner in (helm)"), false, helm},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner in (tiller, helm)"), false, helm},
		{"GET", "/api/v1/secrets?labelSelector=" + q("owner=helm"), false, helm},
		{"GET", "/api/v1/secrets?watch=true&labelSelector=" + q("owner=helm"), false, helm},
		{"GET", "/api/v1/secrets?labelSelector=" + q("app=web") + "&labelSelector=" + q("owner=helm"), false, helm},
		{"GET", "/api/v1/namespaces/payments/configmaps?labelSelector=" + q("owner=helm"), false, helm},
		{"DELETE", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner=helm"), false, helm},

		{"GET", "/api/v1/namespaces/payments/secrets/my-sh.helm.release", true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets/sh.helm.release.v2.web", true, ""},
		{"GET", "/api/v1/namespaces/payments/pods/sh.helm.release.v1.web.v1", true, ""},
		{"GET", "/apis/example.test/v1/namespaces/payments/secrets/sh.helm.release.v1.web.v1", true, ""},
		{"GET", "/api/v1/namespaces/payments/pods?labelSelector=" + q("owner=helm"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner!=helm"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner notin (helm)"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("owner=helmet"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("co-owner=helm"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("ownerin=helm"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=" + q("app=web"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?fieldSelector=" + q("metadata.name=db"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?fieldSelector=" + q("metadata.name!=sh.helm.release.v1.web.v1"), true, ""},
		{"GET", "/api/v1/namespaces/payments/secrets?fieldSelector=" + q("metadata.namespace=sh.helm.release.v1.web.v1"), true, ""},
	})
}

func TestPolicyNonResourcePaths(t *testing.T) {
	const denied = "is denied by agent policy"
	const readOnly = "the proxy is read-only"
	runPolicyCases(t, BuiltinPolicy(), []policyCase{
		{"GET", "/api", true, ""},
		{"GET", "/api?timeout=32s", true, ""},
		{"GET", "/api/v1", true, ""},
		{"GET", "/apis", true, ""},
		{"GET", "/apis/apps", true, ""},
		{"GET", "/apis/apps/v1", true, ""},
		{"GET", "/apis/rbac.authorization.k8s.io/v1", true, ""},
		{"GET", "/version", true, ""},
		{"HEAD", "/version", true, ""},
		{"GET", "/healthz", true, ""},
		{"GET", "/openapi/v2", true, ""},
		{"GET", "/openapi/v3", true, ""},
		{"GET", "/openapi/v3/api", true, ""},
		{"GET", "/openapi/v3/api/v1?hash=ABC", true, ""},
		{"GET", "/openapi/v3/apis", true, ""},
		{"GET", "/openapi/v3/apis/apps", true, ""},
		{"GET", "/openapi/v3/apis/apps/v1", true, ""},
		{"GET", "/openapi/v3/version", true, ""},

		{"GET", "/", false, "the API root path " + denied},
		{"GET", "/metrics", false, "wick: /metrics " + denied},
		{"GET", "/metrics/slis", false, "wick: /metrics " + denied},
		{"GET", "/logs", false, "wick: /logs " + denied},
		{"GET", "/logs/kube-apiserver.log", false, "wick: /logs " + denied},
		{"GET", "/livez", false, "health check path " + denied},
		{"GET", "/readyz", false, "health check path " + denied},
		{"GET", "/healthz/etcd", false, "health check path " + denied},
		{"GET", "/healthz/x/y", false, denied},
		{"GET", "/healthzz", false, "this non-resource path " + denied},
		{"GET", "/versionx", false, "this non-resource path " + denied},
		{"GET", "/version/x", false, denied},
		{"GET", "/openid/v1/jwks", false, "the OpenID discovery path " + denied},
		{"GET", "/.well-known/openid-configuration", false, "the OpenID discovery path " + denied},
		{"GET", "/openapi", false, "this OpenAPI path " + denied},
		{"GET", "/openapi/v1", false, denied},
		{"GET", "/openapi/v2/api", false, denied},
		{"GET", "/openapi/v3/logs", false, denied},
		{"GET", "/openapi/v3/metrics", false, denied},
		{"GET", "/openapi/v3/version/x", false, denied},
		{"GET", "/openapi/v3/api/v1/pods", false, denied},
		{"GET", "/openapi/v3/apis/apps/v1/deployments", false, denied},
		{"GET", "/openapi/v3/apis/APPS", false, denied},
		{"GET", "/apis/APPS", false, "this discovery path " + denied},
		{"GET", "/apis/a_b/v1", false, denied},
		{"GET", "/debug/pprof", false, denied},
		{"GET", "/swagger.json", false, denied},
		{"GET", "/swaggerapi", false, denied},
		{"GET", "/ui", false, denied},
		{"GET", "/watch", false, denied},
		{"GET", "/proxy", false, denied},
		{"GET", "/apiz", false, denied},

		{"POST", "/version", false, "POST requests are denied by agent policy: " + readOnly},
		{"PUT", "/healthz", false, readOnly},
		{"DELETE", "/apis/apps/v1", false, readOnly},
		{"PATCH", "/api", false, readOnly},
		{"POST", "/metrics", false, readOnly},
	})
}

// A deny message for a path outside the API must not repeat request text.
func TestPolicyNonResourceMessageHasNoRequestText(t *testing.T) {
	d := BuiltinPolicy().Decide(parseTarget(t, "GET", "/marker-7f3a/marker-91c2?marker-q=1"))
	if d.Allow || strings.Contains(d.Message, "marker") {
		t.Errorf("got %+v", d)
	}
	limited := mustPolicy(t, "namespaces:\n  allow: [payments]\n")
	d = limited.Decide(parseTarget(t, "GET", "/api/v1/namespaces/Marker%20X/pods"))
	if d.Allow || strings.Contains(d.Message, "Marker") {
		t.Errorf("got %+v", d)
	}
}

func TestPolicyLoneWatchAndProxySegments(t *testing.T) {
	// The API server rejects these paths, and so does the parser, so they
	// never reach the policy.
	for _, target := range []string{"/api/v1/watch", "/api/v1/proxy", "/apis/apps/v1/watch", "/apis/apps/v1/proxy"} {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := ParseRequest("GET", u); err == nil {
			t.Errorf("ParseRequest(%s) = %+v, want an error", target, *r)
		}
	}
	runPolicyCases(t, BuiltinPolicy(), []policyCase{
		// watch and proxy as a group or version name open no deeper path.
		{"GET", "/apis/watch/v1", true, ""},
		{"GET", "/apis/apps/watch", true, ""},
		{"GET", "/apis/apps/proxy", true, ""},
		{"GET", "/api/watch", true, ""},
		{"GET", "/api/proxy", true, ""},
		{"GET", "/api/watch/pods", true, ""},
		// Here proxy is the version, so these are reads of nodes/n1.
		{"GET", "/api/proxy/nodes/n1", true, ""},
		{"GET", "/apis/apps/proxy/nodes/n1", true, ""},
		{"GET", "/api/v1/proxy/nodes/n1", false, "*/proxy"},
		{"GET", "/apis/apps/v1/proxy/nodes", false, "*/proxy"},
	})
}

func TestPolicyNamespaces(t *testing.T) {
	const clusterWide = "a request across all namespaces is denied by agent policy: the policy limits namespaces"
	clusterWideCases := []policyCase{
		{"GET", "/api/v1/pods", false, clusterWide},
		{"GET", "/api/v1/pods?watch=1", false, clusterWide},
		{"GET", "/api/v1/watch/pods", false, clusterWide},
		{"GET", "/api/v1/secrets", false, clusterWide},
		{"GET", "/api/v1/events?limit=500", false, clusterWide},
		{"GET", "/apis/apps/v1/deployments", false, clusterWide},
		{"GET", "/apis/apps/v1/deployments?watch=true", false, clusterWide},
		{"GET", "/api/v1/pods?fieldSelector=" + url.QueryEscape("metadata.namespace=payments"), false, clusterWide},
		{"GET", "/api/v1/namespaces", false, clusterWide},
		{"GET", "/api/v1/namespaces?watch=true", false, clusterWide},
		{"GET", "/api/v1/watch/namespaces", false, clusterWide},
		// A resource that the built-in list does not name counts as namespaced.
		{"GET", "/apis/example.test/v1/widgets", false, clusterWide},
		{"GET", "/apis/example.test/v1/widgets/w", false, clusterWide},
		{"GET", "/apis/example.test/v1/nodes", false, clusterWide},
		{"GET", "/apis/metrics.k8s.io/v1beta1/pods", false, clusterWide},
		{"GET", "/api/v1/Nodes", false, clusterWide},

		{"GET", "/api/v1/nodes", true, ""},
		{"GET", "/api/v1/nodes/n1", true, ""},
		{"GET", "/api/v1/nodes?watch=true", true, ""},
		{"GET", "/api/v1/persistentvolumes", true, ""},
		{"GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles/admin", true, ""},
		{"GET", "/apis/storage.k8s.io/v1/storageclasses", true, ""},
		{"GET", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", true, ""},
		{"GET", "/apis/metrics.k8s.io/v1beta1/nodes", true, ""},
		{"GET", "/api/v1/nodes/n1/proxy/pods", false, "*/proxy"},
		{"GET", "/version", true, ""},
		{"GET", "/apis", true, ""},
		{"GET", "/metrics", false, "/metrics"},
	}

	t.Run("allow list", func(t *testing.T) {
		p := mustPolicy(t, "namespaces:\n  allow: [payments, staging]\n")
		runPolicyCases(t, p, append([]policyCase{
			{"GET", "/api/v1/namespaces/payments/pods", true, ""},
			{"GET", "/api/v1/namespaces/payments/pods?watch=true", true, ""},
			{"GET", "/api/v1/namespaces/staging/secrets/db", true, ""},
			{"GET", "/api/v1/namespaces/payments/pods/web/log", true, ""},
			{"GET", "/api/v1/watch/namespaces/payments/pods", true, ""},
			{"GET", "/apis/apps/v1/namespaces/payments/deployments", true, ""},
			{"GET", "/api/v1/namespaces/payments", true, ""},
			{"GET", "/api/v1/namespaces/payments/status", true, ""},
			{"GET", "/api/v1/namespaces/kube-system/pods", false, "wick: namespace kube-system is denied by agent policy"},
			{"GET", "/api/v1/namespaces/kube-system/secrets/x", false, "wick: namespace kube-system is denied by agent policy"},
			{"GET", "/api/v1/namespaces/kube-system", false, "wick: namespace kube-system is denied by agent policy"},
			{"GET", "/api/v1/namespaces/kube-system/status", false, "wick: namespace kube-system is denied by agent policy"},
			{"GET", "/api/v1/watch/namespaces/kube-system/pods", false, "namespace kube-system is denied"},
			{"GET", "/api/v1/watch/namespaces/kube-system", false, "namespace kube-system is denied"},
			{"GET", "/apis/apps/v1/namespaces/default/deployments?watch=true", false, "namespace default is denied"},
			{"GET", "/api/v1/namespaces/Payments/pods", false, "the namespace is denied by agent policy"},
			{"GET", "/api/v1/namespaces/payments-2/pods", false, "namespace payments-2 is denied"},
			{"GET", "/api/v1/namespaces/pay/pods", false, "namespace pay is denied"},
			// A namespace in the path of a cluster-scoped resource is still
			// checked.
			{"GET", "/api/v1/namespaces/kube-system/nodes", false, "namespace kube-system is denied"},
			// Writes keep the read-only message.
			{"POST", "/api/v1/namespaces/kube-system/pods", false, "the proxy is read-only"},
		}, clusterWideCases...))
	})

	t.Run("deny list", func(t *testing.T) {
		p := mustPolicy(t, "namespaces:\n  deny: [kube-system]\n")
		runPolicyCases(t, p, append([]policyCase{
			{"GET", "/api/v1/namespaces/payments/pods", true, ""},
			{"GET", "/api/v1/namespaces/default/secrets/db", true, ""},
			{"GET", "/api/v1/namespaces/default", true, ""},
			{"GET", "/api/v1/namespaces/kube-system/pods", false, "wick: namespace kube-system is denied by agent policy"},
			{"GET", "/api/v1/namespaces/kube-system", false, "wick: namespace kube-system is denied by agent policy"},
			{"GET", "/api/v1/watch/namespaces/kube-system/secrets", false, "namespace kube-system is denied"},
		}, clusterWideCases...))
	})

	t.Run("allow and deny lists", func(t *testing.T) {
		p := mustPolicy(t, "namespaces:\n  allow: [payments, staging]\n  deny: [staging, kube-system]\n")
		runPolicyCases(t, p, append([]policyCase{
			{"GET", "/api/v1/namespaces/payments/pods", true, ""},
			{"GET", "/api/v1/namespaces/staging/pods", false, "namespace staging is denied"},
			{"GET", "/api/v1/namespaces/kube-system/pods", false, "namespace kube-system is denied"},
			{"GET", "/api/v1/namespaces/default/pods", false, "namespace default is denied"},
		}, clusterWideCases...))
	})

	t.Run("no limits", func(t *testing.T) {
		for _, p := range []*Policy{BuiltinPolicy(), mustPolicy(t, "redact_ips: true\n"), mustPolicy(t, "")} {
			runPolicyCases(t, p, []policyCase{
				{"GET", "/api/v1/pods", true, ""},
				{"GET", "/api/v1/pods?watch=1", true, ""},
				{"GET", "/api/v1/watch/pods", true, ""},
				{"GET", "/apis/apps/v1/deployments", true, ""},
				{"GET", "/api/v1/namespaces", true, ""},
				{"GET", "/api/v1/namespaces/kube-system", true, ""},
				{"GET", "/api/v1/namespaces/kube-system/secrets", true, ""},
				{"GET", "/apis/example.test/v1/widgets", true, ""},
				{"GET", "/api/v1/nodes", true, ""},
			})
		}
	})
}

// ruleIndex returns the row of the policy table that decides the request.
func ruleIndex(p *Policy, r *Request) int {
	for i, rule := range policyRules {
		if _, ok := rule.match(p, r); ok {
			return i
		}
	}
	return -1
}

func TestExplainPrintsTheEnforcedTable(t *testing.T) {
	limited := mustPolicy(t, "namespaces:\n  allow: [payments]\n  deny: [kube-system]\nredact_ips: true\n")
	// One request for each row of the table, in table order.
	samples := []struct{ method, target string }{
		{"POST", "/api/v1/namespaces/payments/pods?dryRun=All"},
		{"GET", "/api/v1/namespaces/payments/pods/web/exec"},
		{"GET", "/api/v1/namespaces/payments/pods/web/attach"},
		{"GET", "/api/v1/namespaces/payments/pods/web/portforward"},
		{"GET", "/api/v1/nodes/n1/proxy/pods"},
		{"POST", "/api/v1/namespaces/payments/serviceaccounts/default/token"},
		{"GET", "/apis/certificates.k8s.io/v1/certificatesigningrequests"},
		{"GET", "/api/v1/namespaces/payments/secrets/sh.helm.release.v1.web.v1"},
		{"GET", "/healthz"},
		{"GET", "/metrics"},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"},
		{"DELETE", "/api/v1/namespaces/payments/pods/web"},
		{"GET", "/api/v1/namespaces/kube-system/pods"},
		{"GET", "/api/v1/pods"},
		{"GET", "/api/v1/namespaces/payments/pods"},
	}
	if len(samples) != len(policyRules) {
		t.Fatalf("%d sample requests for %d table rows; add a sample for each new row", len(samples), len(policyRules))
	}

	var out bytes.Buffer
	if err := limited.Explain(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	for i, s := range samples {
		row := policyRules[i]
		r := parseTarget(t, s.method, s.target)
		if got := ruleIndex(limited, r); got != i {
			t.Errorf("%s %s: decided by row %d, want row %d (%s)", s.method, s.target, got+1, i+1, row.desc)
			continue
		}
		d := limited.Decide(r)
		message, _ := row.match(limited, r)
		if d.Allow != row.allow || (!row.allow && (d.Message == "" || d.Message != message)) {
			t.Errorf("%s %s: Decide = %+v, but row %d has allow=%v and message %q", s.method, s.target, d, i+1, row.allow, message)
		}
		effect := "deny "
		if row.allow {
			effect = "allow"
		}
		line := fmt.Sprintf("%3d. %s  %s\n", i+1, effect, row.desc)
		if !strings.Contains(text, line) {
			t.Errorf("the explain output does not have the line %q", line)
		}
	}
	// The lines are in table order.
	last := -1
	for i, row := range policyRules {
		at := strings.Index(text, row.desc)
		if at <= last {
			t.Errorf("row %d (%s) is not after row %d in the explain output", i+1, row.desc, i)
		}
		last = at
	}
	for _, want := range []string{
		"A request that matches no rule is denied.",
		"  allow: payments\n",
		"  deny: kube-system\n",
		"redact_ips: true\n",
		"pods/exec", "pods/attach", "pods/portforward", "*/proxy", "serviceaccounts/token", "certificatesigningrequests",
		"dryRun", "owner=helm", "sh.helm.release.v1.", "/healthz", "/version", "/metrics",
		"selfsubjectaccessreviews", "selfsubjectrulesreviews", "selfsubjectreviews",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the explain output does not contain %q:\n%s", want, text)
		}
	}

	out.Reset()
	if err := BuiltinPolicy().Explain(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"source: built-in, no policy file\n",
		"  allow: all namespaces\n",
		"  deny: none\n",
		"The policy does not limit namespaces",
		"redact_ips: false\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the explain output of the built-in policy does not contain %q:\n%s", want, out.String())
		}
	}
}

// setHome points the user home directory at a new directory and returns the
// policy file path under it.
func setHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".config", "wick")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "agent-policy.yaml")
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadPolicyReadsTheUserConfigDirectory(t *testing.T) {
	path := setHome(t)
	const text = "namespaces:\n  allow: [staging, payments, staging]\n  deny: [kube-system]\nredact_ips: true\n"
	writeFile(t, path, text)

	p, err := LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DefaultPolicyPath(); err != nil || got != path {
		t.Errorf("DefaultPolicyPath() = %q, %v, want %q", got, err, path)
	}
	sum := sha256.Sum256([]byte(text))
	if p.Source() != path || p.Hash() != hex.EncodeToString(sum[:]) {
		t.Errorf("Source() = %q, Hash() = %q", p.Source(), p.Hash())
	}
	if !p.RedactIPs {
		t.Error("RedactIPs is false")
	}
	runPolicyCases(t, p, []policyCase{
		{"GET", "/api/v1/namespaces/payments/pods", true, ""},
		{"GET", "/api/v1/namespaces/staging/pods", true, ""},
		{"GET", "/api/v1/namespaces/default/pods", false, "namespace default is denied"},
		{"GET", "/api/v1/namespaces/kube-system/pods", false, "namespace kube-system is denied"},
		{"GET", "/api/v1/pods", false, "the policy limits namespaces"},
	})
	var out bytes.Buffer
	if err := p.Explain(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"source: " + path + "\n", "sha256: " + p.Hash() + "\n", "  allow: payments, staging\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the explain output does not contain %q:\n%s", want, out.String())
		}
	}
}

func TestLoadPolicyIgnoresTheWorkingDirectory(t *testing.T) {
	setHome(t)
	const limits = "namespaces:\n  allow: [from-working-directory]\nredact_ips: true\n"
	work := t.TempDir()
	repo := filepath.Join(work, "repo", "sub")
	for _, path := range []string{
		filepath.Join(repo, "agent-policy.yaml"),
		filepath.Join(repo, ".wick.yaml"),
		filepath.Join(repo, ".config", "wick", "agent-policy.yaml"),
		filepath.Join(work, "repo", "agent-policy.yaml"),
		filepath.Join(work, "agent-policy.yaml"),
		filepath.Join(work, ".config", "wick", "agent-policy.yaml"),
	} {
		writeFile(t, path, limits)
	}
	t.Chdir(repo)

	p, err := LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if p.Source() != "" || p.Hash() != "" || p.RedactIPs || p.limitsNamespaces() {
		t.Errorf("the policy is not the built-in policy: %+v", p)
	}
	runPolicyCases(t, p, []policyCase{
		{"GET", "/api/v1/pods", true, ""},
		{"GET", "/api/v1/namespaces/kube-system/pods", true, ""},
		{"GET", "/api/v1/namespaces/payments/pods/web/exec", false, "pods/exec"},
	})
}

func TestLoadPolicyRejectsARelativeHome(t *testing.T) {
	work := t.TempDir()
	writeFile(t, filepath.Join(work, "home", ".config", "wick", "agent-policy.yaml"), "redact_ips: true\n")
	t.Chdir(work)
	t.Setenv("HOME", "home")
	t.Setenv("USERPROFILE", "home")
	if p, err := LoadPolicy(); err == nil {
		t.Errorf("LoadPolicy() = %+v, want an error", p)
	}
	if p, err := loadPolicyFile("agent-policy.yaml"); err == nil {
		t.Errorf("loadPolicyFile with a relative path = %+v, want an error", p)
	}
}

func TestLoadPolicyFailsClosed(t *testing.T) {
	tests := map[string]string{
		"unknown key":              "namespace:\n  allow: [payments]\n",
		"unknown nested key":       "namespaces:\n  allowed: [payments]\n",
		"bad YAML":                 "namespaces: [\n",
		"wrong type":               "namespaces:\n  allow: payments\n",
		"list at the top":          "- payments\n",
		"upper case name":          "namespaces:\n  allow: [Payments]\n",
		"glob":                     "namespaces:\n  allow: ['pay*']\n",
		"all namespaces glob":      "namespaces:\n  deny: ['*']\n",
		"empty name":               "namespaces:\n  allow: ['']\n",
		"name with a slash":        "namespaces:\n  deny: [a/b]\n",
		"name that is too long":    "namespaces:\n  allow: [" + strings.Repeat("a", 64) + "]\n",
		"empty allow list":         "namespaces:\n  allow: []\n",
		"allow with no value":      "namespaces:\n  allow:\n",
		"allow is null":            "namespaces:\n  allow: ~\n",
		"allow entries commented":  "namespaces:\n  allow:\n  # - payments\n  deny: [kube-system]\n",
		"null allow entry":         "namespaces:\n  allow: [null]\n",
		"empty deny list":          "namespaces:\n  deny: []\n",
		"deny with no value":       "namespaces:\n  deny:\n",
		"deny entries commented":   "namespaces:\n  allow: [payments]\n  deny:\n  # - kube-system\n",
		"namespaces with no keys":  "namespaces:\n",
		"namespaces is empty":      "namespaces: {}\n",
		"redact_ips with no value": "redact_ips:\n",
		"duplicate nested key":     "namespaces:\n  allow: [a]\n  allow: [b]\n",
		"alias as namespace list":  "x: &a [payments]\nnamespaces:\n  allow: *a\n",
		"merge key":                "namespaces:\n  <<: {allow: [payments]}\n",
		"null document":            "~\n",
		"two documents":            "redact_ips: true\n---\nnamespaces:\n  allow: [payments]\n",
		"redact_ips not a bool":    "redact_ips: sometimes\n",
		"duplicate key":            "redact_ips: true\nredact_ips: false\n",
		"file larger than 1 MiB":   "# " + strings.Repeat("x", maxPolicyFile) + "\n",
		"namespaces not a map":     "namespaces: payments\n",
		"number as namespace":      "namespaces:\n  allow: [1.5]\n",
		"namespace starts with -":  "namespaces:\n  allow: ['-a']\n",
	}
	for name, text := range tests {
		t.Run(name, func(t *testing.T) {
			path := setHome(t)
			writeFile(t, path, text)
			if p, err := LoadPolicy(); err == nil {
				t.Errorf("LoadPolicy() = %+v, want an error", p)
			}
		})
	}

	t.Run("the path is a directory", func(t *testing.T) {
		path := setHome(t)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if p, err := LoadPolicy(); err == nil {
			t.Errorf("LoadPolicy() = %+v, want an error", p)
		}
	})

	t.Run("a missing file gives the built-in policy", func(t *testing.T) {
		setHome(t)
		p, err := LoadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		if p.Source() != "" || p.limitsNamespaces() {
			t.Errorf("got %+v", p)
		}
	})

	t.Run("an empty file has no limits and keeps its hash", func(t *testing.T) {
		path := setHome(t)
		writeFile(t, path, "# no settings\n")
		p, err := LoadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		if p.Source() != path || p.Hash() == "" || p.limitsNamespaces() || p.RedactIPs {
			t.Errorf("got %+v", p)
		}
	})
}

func TestPolicyInASession(t *testing.T) {
	rec := &recorder{}
	p := mustPolicy(t, "namespaces:\n  allow: [payments]\n")
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec), Policy: p.Decide})

	denied := []struct{ method, target, message string }{
		{"GET", "/api/v1/namespaces/payments/pods/web/exec?command=sh", "wick: pods/exec is denied by agent policy"},
		{"POST", "/api/v1/namespaces/payments/pods?dryRun=All", dryRunMessage},
		{"DELETE", "/api/v1/namespaces/payments/pods/web", "wick: delete is denied by agent policy: the proxy is read-only"},
		{"GET", "/metrics", "wick: /metrics is denied by agent policy"},
		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=owner%3Dhelm", helmMessage},
		{"GET", "/api/v1/namespaces/kube-system/secrets", "wick: namespace kube-system is denied by agent policy"},
		{"GET", "/api/v1/pods?watch=true", clusterWideMsg},
		{"POST", "/api/v1/watch/namespaces/payments/pods", "wick: POST requests are denied by agent policy: the proxy is read-only"},
	}
	for _, c := range denied {
		st := wantStatus(t, do(t, s, c.method, c.target), http.StatusForbidden)
		if st.Message != c.message || st.Reason != "Forbidden" {
			t.Errorf("%s %s: message %q, reason %q, want message %q", c.method, c.target, st.Message, st.Reason, c.message)
		}
	}
	if n := rec.count(); n != 0 {
		t.Fatalf("the upstream received %d requests for denied requests", n)
	}

	allowed := []struct{ method, target string }{
		{"GET", "/api/v1/namespaces/payments/pods?limit=500"},
		{"GET", "/healthz"},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"},
	}
	for i, c := range allowed {
		if got := do(t, s, c.method, c.target); got.code != http.StatusOK {
			t.Errorf("%s %s: status code %d, want 200; body: %s", c.method, c.target, got.code, got.body)
		}
		if n := rec.count(); n != i+1 {
			t.Fatalf("the upstream received %d requests, want %d", n, i+1)
		}
		last := rec.last(t)
		if last.Method != c.method || last.URL.RequestURI() != c.target {
			t.Errorf("the upstream received %s %s, want %s %s", last.Method, last.URL.RequestURI(), c.method, c.target)
		}
	}
}

// Someone other than the owner must not be able to change the policy through
// a symbolic link or a file that other users can write.
func TestLoadPolicyRejectsUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.yaml")
	writeFile(t, target, "redact_ips: true\n")

	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symbolic link: %v", err)
	}
	if p, err := loadPolicyFile(link); err == nil {
		t.Errorf("loadPolicyFile(symbolic link) = %+v, want an error", p)
	}

	if runtime.GOOS == "windows" {
		return
	}
	writable := filepath.Join(dir, "writable.yaml")
	writeFile(t, writable, "redact_ips: true\n")
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}
	if p, err := loadPolicyFile(writable); err == nil {
		t.Errorf("loadPolicyFile(mode 0666) = %+v, want an error", p)
	}
	if err := os.Chmod(writable, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicyFile(writable); err != nil {
		t.Errorf("loadPolicyFile(mode 0644): %v", err)
	}
}
