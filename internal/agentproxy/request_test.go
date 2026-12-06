package agentproxy

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseRequest(t *testing.T) {
	tests := []struct {
		method string
		target string
		want   Request
	}{
		{"GET", "/api/v1/pods", Request{Verb: "list", IsResource: true, Version: "v1", Resource: "pods"}},
		{"GET", "/api/v1/namespaces/payments/pods", Request{Verb: "list", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods"}},
		{"GET", "/api/v1/namespaces/payments/pods/web", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web"}},
		{"HEAD", "/api/v1/namespaces/payments/pods/web", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web"}},
		{"GET", "/api/v1/namespaces/payments/pods/web/log?container=c", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web", Subresource: "log"}},
		{"POST", "/api/v1/namespaces/payments/pods/web/exec?command=sh", Request{Verb: "create", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web", Subresource: "exec"}},
		{"GET", "/api/v1/namespaces/payments/pods/web/exec", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web", Subresource: "exec"}},
		{"POST", "/api/v1/namespaces/payments/serviceaccounts/default/token", Request{Verb: "create", IsResource: true, Version: "v1", Namespace: "payments", Resource: "serviceaccounts", Name: "default", Subresource: "token"}},
		{"GET", "/api/v1/namespaces/payments/services/web/proxy/metrics/raw", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "services", Name: "web", Subresource: "proxy"}},
		{"GET", "/api/v1/nodes/n1/proxy/logs", Request{Verb: "get", IsResource: true, Version: "v1", Resource: "nodes", Name: "n1", Subresource: "proxy"}},

		{"GET", "/api/v1/namespaces", Request{Verb: "list", IsResource: true, Version: "v1", Resource: "namespaces"}},
		{"GET", "/api/v1/namespaces/payments", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "namespaces", Name: "payments"}},
		{"GET", "/api/v1/namespaces/payments/status", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "namespaces", Name: "payments", Subresource: "status"}},
		{"PUT", "/api/v1/namespaces/payments/finalize", Request{Verb: "update", IsResource: true, Version: "v1", Namespace: "payments", Resource: "namespaces", Name: "payments", Subresource: "finalize"}},

		{"GET", "/apis/apps/v1/deployments", Request{Verb: "list", IsResource: true, Group: "apps", Version: "v1", Resource: "deployments"}},
		{"GET", "/apis/apps/v1/namespaces/payments/deployments/api/scale", Request{Verb: "get", IsResource: true, Group: "apps", Version: "v1", Namespace: "payments", Resource: "deployments", Name: "api", Subresource: "scale"}},
		{"GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles/admin", Request{Verb: "get", IsResource: true, Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles", Name: "admin"}},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", Request{Verb: "create", IsResource: true, Group: "authorization.k8s.io", Version: "v1", Resource: "selfsubjectaccessreviews"}},
		{"POST", "/apis/certificates.k8s.io/v1/certificatesigningrequests", Request{Verb: "create", IsResource: true, Group: "certificates.k8s.io", Version: "v1", Resource: "certificatesigningrequests"}},

		{"GET", "/api/v1/namespaces/payments/pods?watch=true&resourceVersion=5", Request{Verb: "watch", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods"}},
		{"GET", "/api/v1/pods?watch=1", Request{Verb: "watch", IsResource: true, Version: "v1", Resource: "pods"}},
		{"GET", "/api/v1/pods?watch", Request{Verb: "watch", IsResource: true, Version: "v1", Resource: "pods"}},
		{"GET", "/api/v1/pods?watch=false", Request{Verb: "list", IsResource: true, Version: "v1", Resource: "pods"}},
		{"GET", "/api/v1/pods?watch=0", Request{Verb: "list", IsResource: true, Version: "v1", Resource: "pods"}},
		{"GET", "/api/v1/namespaces/payments/pods/web?watch=true", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web"}},
		{"GET", "/api/v1/watch/pods", Request{Verb: "watch", IsResource: true, Version: "v1", Resource: "pods"}},
		{"GET", "/api/v1/watch/namespaces/payments/secrets/db", Request{Verb: "watch", IsResource: true, Version: "v1", Namespace: "payments", Resource: "secrets", Name: "db"}},
		{"POST", "/api/v1/watch/pods", Request{Verb: "watch", IsResource: true, Version: "v1", Resource: "pods"}},
		{"DELETE", "/api/v1/watch/namespaces/payments/pods", Request{Verb: "watch", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods"}},
		{"GET", "/apis/apps/v1/watch/namespaces/payments/deployments", Request{Verb: "watch", IsResource: true, Group: "apps", Version: "v1", Namespace: "payments", Resource: "deployments"}},

		{"POST", "/api/v1/namespaces/payments/secrets", Request{Verb: "create", IsResource: true, Version: "v1", Namespace: "payments", Resource: "secrets"}},
		{"PUT", "/api/v1/namespaces/payments/secrets/db", Request{Verb: "update", IsResource: true, Version: "v1", Namespace: "payments", Resource: "secrets", Name: "db"}},
		{"PATCH", "/api/v1/namespaces/payments/secrets/db", Request{Verb: "patch", IsResource: true, Version: "v1", Namespace: "payments", Resource: "secrets", Name: "db"}},
		{"DELETE", "/api/v1/namespaces/payments/secrets/db", Request{Verb: "delete", IsResource: true, Version: "v1", Namespace: "payments", Resource: "secrets", Name: "db"}},
		{"DELETE", "/api/v1/namespaces/payments/secrets", Request{Verb: "deletecollection", IsResource: true, Version: "v1", Namespace: "payments", Resource: "secrets"}},

		{"GET", "/", Request{Verb: "get"}},
		{"GET", "/version", Request{Verb: "get"}},
		{"GET", "/healthz", Request{Verb: "get"}},
		{"GET", "/openapi/v3/apis/apps/v1", Request{Verb: "get"}},
		{"GET", "/metrics", Request{Verb: "get"}},
		{"GET", "/api", Request{Verb: "get"}},
		{"GET", "/api/v1", Request{Verb: "get"}},
		{"GET", "/apis", Request{Verb: "get"}},
		{"GET", "/apis/apps", Request{Verb: "get"}},
		{"GET", "/apis/apps/v1", Request{Verb: "get"}},
		{"POST", "/version", Request{Verb: "post"}},
		{"HEAD", "/version", Request{Verb: "head"}},
		{"DELETE", "/apis/apps/v1", Request{Verb: "delete"}},

		{"HEAD", "/api/v1/namespaces/payments/pods/web", Request{Verb: "get", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web"}},
		{"GET", "/api/v1/proxy/nodes/n1/metrics", Request{Verb: "proxy", IsResource: true, Version: "v1", Resource: "nodes", Name: "n1"}},
		{"POST", "/api/v1/proxy/namespaces/payments/services/web/admin", Request{Verb: "proxy", IsResource: true, Version: "v1", Namespace: "payments", Resource: "services", Name: "web"}},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews?dryRun=All", Request{Verb: "create", IsResource: true, Group: "authorization.k8s.io", Version: "v1", Resource: "selfsubjectaccessreviews", DryRun: true}},
		{"POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", Request{Verb: "create", IsResource: true, Group: "authorization.k8s.io", Version: "v1", Resource: "selfsubjectaccessreviews"}},
		{"PATCH", "/api/v1/namespaces/payments/pods/web?dryRun=", Request{Verb: "patch", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", Name: "web", DryRun: true}},

		{"GET", "/api/v1/namespaces/payments/secrets?labelSelector=name%3Dweb%2Cowner%3Dhelm", Request{Verb: "list", IsResource: true, Version: "v1", Namespace: "payments", Resource: "secrets", LabelSelector: []string{"name=web,owner=helm"}}},
		{"GET", "/api/v1/namespaces/payments/pods?fieldSelector=metadata.name%3Dweb&watch=true", Request{Verb: "watch", IsResource: true, Version: "v1", Namespace: "payments", Resource: "pods", FieldSelector: []string{"metadata.name=web"}}},
		{"GET", "/api/v1/pods?fieldSelector=a%3Db&labelSelector=c&fieldSelector=d%3De&labelSelector=", Request{Verb: "list", IsResource: true, Version: "v1", Resource: "pods", LabelSelector: []string{"c", ""}, FieldSelector: []string{"a=b", "d=e"}}},
		{"GET", "/version?labelSelector=x", Request{Verb: "get", LabelSelector: []string{"x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			u, err := url.ParseRequestURI(tt.target)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseRequest(tt.method, u)
			if err != nil {
				t.Fatal(err)
			}
			want := tt.want
			want.Path = u.Path
			want.Method = tt.method
			if !reflect.DeepEqual(*got, want) {
				t.Errorf("got  %+v\nwant %+v", *got, want)
			}
		})
	}
}

func TestParseRequestRejects(t *testing.T) {
	tests := []struct{ method, target string }{
		{"GET", "/api/v1/namespaces/payments/../kube-system/secrets"},
		{"GET", "/api/v1/./pods"},
		{"GET", "/api/v1//pods"},
		{"GET", "//api/v1/pods"},
		{"GET", "/api/v1/pods/"},
		{"GET", "/api/v1/namespaces/a%2Fb/pods"},
		{"GET", "/api/v1/namespaces/a%2fb/pods"},
		{"GET", "/api/v1/namespaces/%2e%2e/pods"},
		{"GET", "/api/v1/namespaces/payments/pods/%2E%2E"},
		{"GET", "/api/v1/%70ods"},
		{"CONNECT", "/api/v1/pods"},
		{"TRACE", "/version"},
		{"GET", "/api/v1/watch"},
		{"GET", "/api/v1/proxy"},
		{"GET", "/apis/apps/v1/watch"},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			u, err := url.ParseRequestURI(tt.target)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := ParseRequest(tt.method, u); err == nil {
				t.Errorf("got %+v, want an error", *got)
			}
		})
	}
}

type acceptCase struct {
	Command string `json:"command"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Accept  string `json:"accept"`
	Want    string `json:"want"`
}

// loadAcceptCases reads Accept headers that kubectl v1.34.1 sent to a local
// test server.
func loadAcceptCases(t *testing.T) []acceptCase {
	t.Helper()
	data, err := os.ReadFile("testdata/kubectl_accept.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []acceptCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no recorded Accept headers")
	}
	return cases
}

func TestRewriteAccept(t *testing.T) {
	sawTable, sawProtobuf := false, false
	for _, c := range loadAcceptCases(t) {
		t.Run(c.Command+" "+c.Path, func(t *testing.T) {
			got := rewriteAccept(c.Accept)
			if got != c.Want {
				t.Errorf("rewriteAccept(%q) = %q, want %q", c.Accept, got, c.Want)
			}
			for r := range strings.SplitSeq(got, ",") {
				if mediaType, _, _ := strings.Cut(r, ";"); mediaType != "application/json" {
					t.Errorf("result %q has the range %q", got, r)
				}
			}
			if strings.Contains(c.Accept, "as=Table") {
				sawTable = true
				const table = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;v=v1beta1;g=meta.k8s.io"
				if !strings.HasPrefix(got, table) {
					t.Errorf("result %q does not start with the Table ranges", got)
				}
			}
			if strings.Contains(c.Accept, "protobuf") {
				sawProtobuf = true
			}
		})
	}
	if !sawTable || !sawProtobuf {
		t.Errorf("recorded headers: Table case %v, protobuf case %v, want both", sawTable, sawProtobuf)
	}
}

func TestRewriteAcceptOtherInputs(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", "application/json"},
		{"*/*", "application/json"},
		{"application/vnd.kubernetes.protobuf", "application/json"},
		{"application/cbor, application/yaml;q=0.5", "application/json"},
		{"application/jsonpatch", "application/json"},
		{"Application/JSON ; as=Table;v=v1;g=meta.k8s.io , application/vnd.kubernetes.protobuf", "Application/JSON ; as=Table;v=v1;g=meta.k8s.io"},
		{"application/vnd.kubernetes.protobuf;stream=watch, application/json;stream=watch;q=0.9", "application/json;stream=watch;q=0.9"},
		// A quoted value can hide a comma. The API server splits at every
		// comma, so it would read the protobuf range here.
		{`application/json;q=0.1;x="a,application/vnd.kubernetes.protobuf;y="`, "application/json"},
		{`application/json;profile="https://example.test/a,b", text/html`, "application/json"},
		{`application/json;x=a\b`, "application/json"},
	}
	for _, tt := range tests {
		if got := rewriteAccept(tt.in); got != tt.want {
			t.Errorf("rewriteAccept(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCleanHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer x")
	h.Set("Impersonate-User", "admin")
	h.Add("Impersonate-Group", "system:masters")
	h.Set("Impersonate-Uid", "1")
	h.Set("Impersonate-Extra-Scopes", "all")
	h.Set("Accept-Encoding", "gzip")
	h["impersonate-user"] = []string{"admin"}
	h.Set("User-Agent", "kubectl")
	cleanHeaders(h)
	if len(h) != 1 || h.Get("User-Agent") != "kubectl" {
		t.Errorf("headers after cleaning: %v", h)
	}
}
