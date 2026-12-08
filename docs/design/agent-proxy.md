# Agent proxy

Status: planned. No code exists yet. Issues #56 to #65 track the work.

This document describes the first release of `wick proxy` and `wick run`. The issues hold the exact scope and pass conditions. This document holds the reasons and the threat model.

## Problem

RBAC controls what an identity can see. An AI agent that uses your kubeconfig has your identity. Every Secret, environment variable, ConfigMap value and log line that you can read can go into the agent's context, and from there into prompts, transcripts and provider logs.

`wick` redacts text that you pipe through it. An agent does not pipe its output through anything. It calls `kubectl`, a Kubernetes MCP server or client-go directly.

## Solution

A local proxy sits between the agent and the API server. The agent gets a kubeconfig that points at the proxy. The proxy holds the real credentials, forwards read requests and redacts each response by resource type before the agent sees it.

```sh
# Start the proxy, run the agent through it, clean up when the agent exits.
wick run --context staging -- claude

# Run the proxy alone, for an agent that starts some other way.
wick proxy --context staging
```

Inside the session, the agent uses `kubectl` as usual:

```text
$ kubectl get secret ledger-creds -n payments -o yaml
data:
  DB_PASSWORD: W1JFREFDVEVEOmt1YmVybmV0ZXMtc2VjcmV0XQ==  # base64 of [REDACTED:kubernetes-secret]
$ kubectl exec -n payments ledger-api-7d9 -- cat /etc/creds/key
Error from server (Forbidden): wick: pods/exec is denied by agent policy
```

The same binary installs as the `kubectl-wick` plugin, so `kubectl wick run` also works.

## First release scope

In scope:

- Read-only access: `get`, `list` and `watch`.
- Redaction of objects, lists, Tables, watch streams and pod logs.
- Built-in denies, namespace rules and a per-resource policy.
- `--tokenize` sessions.
- `--audit FILE` and an exit summary.
- Homebrew, `install.sh` and a `krypsis-io` krew index.

Not in scope:

- Writes. Every non-read request returns 403. The only exceptions are the self-check requests that `kubectl auth can-i` and `kubectl auth whoami` send.
- Helm. Helm stores releases as Secrets, and the proxy masks Secret data, so Helm cannot work. The proxy returns 403 with a clear message for Helm release requests.
- An OS sandbox for the agent (`--sandbox`).
- Windows. `wick run` and `wick proxy` exit 2 on Windows. Plain `wick` still works there.
- The official `kubernetes-sigs/krew-index` listing.

The sandbox and the official krew listing wait for a request from an outside user.

## Threat model

Assume that the agent can run any shell command as your OS user. It can kill the proxy, read files or edit config. It can do this on purpose, by accident, or because text in the cluster told it to (prompt injection). A log line or an annotation is enough for that.

A process that runs as your user can do anything you can do. So the design does not try to make the proxy impossible to stop. Each attack must end in one of two results:

1. The agent loses access. This is acceptable.
2. The agent gets real credentials or a direct path to the API server. The design must close this result, or the docs must state it plainly.

| Attack | Result | First release |
|---|---|---|
| Kill the proxy | The derived kubeconfig points at a dead port. Access fails closed. | `wick run` ends the agent and exits 2. |
| Kill `wick run` | The proxy dies with it. Access fails closed. | Covered. |
| Use `~/.kube/config` or another kubeconfig | Full access without redaction. | Not stopped. The docs and the startup warning say so. |
| Get a new token from a cloud CLI (`aws eks get-token`, `gcloud`, `az`) | Full access without redaction. | Not stopped. The docs say so. |
| Edit the policy file | The running proxy reads the policy once at start. A restart needs real credentials, which is the row above. | Covered. |
| Use API features that create credentials or skip redaction: `serviceaccounts/token`, CSRs, `exec`, `*/proxy`, `Impersonate-*` | Bypass through the proxy. | Built-in denies and header removal. |
| Overwrite a real Secret with redacted text | Data loss. | Read-only. |
| Use another local tool that has its own kubeconfig, such as an IDE | Access through that tool. | Out of scope. The docs say so. |
| Redaction misses a value | The value reaches the agent. | Structural rules for known kinds, the detector for all other strings, fail-closed decoding and end-to-end tests. |

The first release is a guardrail. It keeps secrets out of an agent's context during normal work. It does not stop an agent that deliberately uses your real kubeconfig. The cheapest real boundary is a ServiceAccount for agent sessions that cannot read Secrets or other sensitive resources. Read-only access alone does not protect Secret contents, because read access includes `get secrets`. The README and the startup warning tell users this.

## Architecture

```text
agent ──(derived kubeconfig: https://127.0.0.1:PORT, session token, session CA)──▶
  wick proxy ── policy ── upstream (client-go rest + clientcmd, your kubeconfig) ──▶ API server
             ◀── response redaction (JSON, Table, watch, logs) ◀──
```

Code goes in `internal/agentproxy`, with one file for each part: session, request, upstream, policy, response, logstream, tokens and audit. The commands go in `internal/cmd`. Nothing outside these imports the proxy. The `format` package and plain `wick` do not change, except for the last-applied fix in #57.

### Session

- The proxy runs in the `wick` process. It listens on `127.0.0.1` on a random port.
- Each session has its own CA and bearer token. The derived kubeconfig holds both. A request without the token gets 401, so a local process that cannot read the derived kubeconfig cannot use the session. A process that runs as the same OS user can read that file and use the token.
- When the session ends, the token and CA stop working.
- The listener accepts at most 256 connections at the same time. A connection over the cap waits in the accept queue until another connection closes.
- A connection with no request in progress closes after 2 minutes. The idle timeout applies between requests, so it does not end a watch or a log follow. client-go closes its own idle connections after 90 seconds, so the client usually closes first. The 10-second header timeout also limits the TLS handshake.

### Upstream

- The proxy loads your kubeconfig and context with client-go `clientcmd` and builds the transport with `rest`. This supports exec plugins (EKS, GKE, AKS, OIDC), client certificates and proxies.
- The proxy imports only `rest` and `clientcmd` from client-go. A stripped darwin/arm64 build measured 4.5 MB without client-go, 9.2 MB with these two packages and 24.1 MB with `discovery` and `restmapper` added. A test runs `go list -deps ./cmd/wick` and fails if `k8s.io/client-go/kubernetes`, `discovery` or `restmapper` appear.
- The proxy removes the agent's `Authorization` header and all `Impersonate-*` headers before the upstream request.
- The proxy sends `Accept` with JSON alternatives only and keeps the Table parameters. `kubectl describe` asks for protobuf first, so this rewrite is necessary.
- The proxy owns upstream errors. An unreachable API server gives 502. A failed exec plugin, such as an expired SSO login, gives 401. The error text and any plugin output go through the detector first.

### Policy

- Read verbs pass: `get`, `list`, `watch`. POST passes only for `selfsubjectaccessreviews`, `selfsubjectrulesreviews` and `selfsubjectreviews`. All other requests return 403. Server-side dry-run also returns 403.
- Built-in denies apply with or without a policy file: `pods/exec`, `pods/attach`, `pods/portforward`, `*/proxy`, `serviceaccounts/token`, `certificatesigningrequests`.
- The proxy classifies non-resource paths by path first. Discovery, `/version`, `/healthz` and `/openapi/*` pass to the response stage. The path, not the content type, selects the response handling. `/openapi/v3` and `/healthz` can arrive as `text/plain`, so content type alone would break `kubectl explain`. Other non-resource paths, such as `/metrics`, are denied.
- The policy is one ordered table of rules. The first rule that matches a request decides. A request that matches no rule is denied. The deny rules for dry-run, the built-in denies and Helm come before every allow rule.
- A read needs a read verb and a GET or HEAD method. The API server gives a path with the `watch` prefix, such as `/api/v1/watch/pods`, the `watch` verb for every method.
- The proxy allows non-resource paths by exact match, not by prefix. `/healthz` passes and `/healthz/etcd` does not.
- Helm release requests are requests for core Secrets or ConfigMaps with a name that starts with `sh.helm.release.v1.` or a label selector with `owner=helm`. The name comes from the path or from a `metadata.name` field selector, as in the API server.
- A list or watch of ConfigMaps without a Helm selector can still return Helm releases that the ConfigMap driver stores. The release is gzip and base64, so the detector cannot see the values in it. The response stage replaces every `data` and `binaryData` value of an object that has the label `owner=helm` or `OWNER=TILLER`, or a name that starts with `sh.helm.release.v1.`.
- When the policy limits namespaces, a cluster-wide list or watch of a namespaced resource returns 403. The proxy does not filter all-namespace responses.
- The proxy has no discovery client, so the policy holds a fixed list of the built-in cluster-scoped resources. A resource that is not in the list counts as namespaced. A cluster-scoped custom resource therefore returns 403 while the policy limits namespaces.
- While the policy limits namespaces, a list or watch of `namespaces` returns 403, because the response holds the namespaces outside the limit. A get of a permitted namespace passes.
- The policy file is `~/.config/wick/agent-policy.yaml`, next to the global `config.yaml`. The proxy never reads it from the working directory. An agent can edit files in the repository it works in. A missing file gives the built-in policy. A file that the proxy cannot read or parse stops the session, and so does a file with an unknown key.
- The proxy opens the policy file once and does all checks on that descriptor. The file must not be a symbolic link and must be a regular file. On Unix, it must belong to the user or to root, and the group and other users must not have write permission. The proxy reads and hashes the file through the same descriptor. On Windows, the proxy checks for a symbolic link before the open, and checks for a regular file on the descriptor.
- `wick proxy --explain` prints the effective policy from the same table that the proxy uses.

The policy file has these keys:

```yaml
namespaces:
  allow: [payments, staging]   # when set, only these namespaces
  deny: [kube-system]          # these namespaces are denied, also when allow names them
redact_ips: true               # true turns the ipv4 and ipv6 rules on; the default is false
```

Namespace names are exact. The file has no key that removes a built-in deny or allows a write. A key with no value, an empty list and an empty `namespaces` map each stop the session, because such a key could mean no limit or a limit that permits nothing.

### Configuration in proxy mode

A repository `.wick.yaml` can only make output stricter:

- The proxy uses only `patterns` and `blocklist` from it, and ignores other keys with a notice on stderr.
- Repository patterns always use the standard placeholder. A custom `replacement` could otherwise put the original value back.
- Secret masking ignores `disable_rules`.
- The `ipv4` and `ipv6` rules are off unless the agent policy turns them on. With them on, pod IPs, cluster IPs, node addresses and Table IP cells all become `[REDACTED]`, which blocks network debugging. The docs state that IP addresses reach the agent by default.

### Response redaction

Structural rules run first. The detector then runs on all remaining strings, through `format.ProcessJSON` with one detector for each session.

- The proxy decodes JSON strictly. A body that does not decode returns 502. An unknown body never passes through as plain text. The agent receives a new encoding of the decoded value, never the upstream bytes.
- A response whose `Content-Type` is not `application/json` returns 502, except on the paths below. The response stage does not rely on the `Accept` header that the request stage sends. The upstream transport can decode a gzip body before the response stage runs. A response that still has a `Content-Encoding` at the response stage returns 502.
- A `206 Partial Content` response, or a response with a `Content-Range` header, returns 502. The proxy sends a new encoding of each body, so a byte range of the upstream body does not apply to it. The request stage removes the `Range` and `If-Range` headers.
- `/healthz` is the only plain-text exception. Its body goes through the detector as text, and only when it is at most 256 bytes. A larger body returns 502.
- `/openapi/*` bodies decode as JSON whatever the content type says. A body that does not decode returns 502.
- List items from the API do not carry `kind`. The proxy reads the kind from the List's own `kind`, then from the URL path. A response from a `/secrets` path is always a Secret.
- The `items` of a list and the `rows` of a Table must be an array or `null`. In the envelope of a collection response, any other form returns 502. A nested list, such as a `SecretList` inside an object or a watch event, does not return 502 for this. When it is a `SecretList` or is in a Secret position, an `items` value that is not an array becomes the placeholder as a whole, and the response is 200. A list inside a Secret position, or inside a `SecretList`, gets the Secret rule for all its items. A `SecretList` or a `Secret` at any depth of an object, such as in the status of a custom resource, gets the Secret rule too.
- Identity fields skip the detector: `metadata.name`, `namespace`, `uid`, `resourceVersion`, `generation`, `continue`, the identity fields of `ownerReferences`, `kind`, `apiVersion`, and the Table cell in the `name` column. Without this rule, the detector changed a `resourceVersion` that looked like a phone number and a node name that contained an IP address. That breaks watch resume and follow-up reads. A secret in an object name reaches the agent, and the docs say so.
- A Table cell in the `name` column skips the detector only when it equals the name of the row object. A custom resource can define a column with that name for any field. In a Table watch, only the first event has the column definitions. The proxy keeps the name columns of that event for the later events.
- Secret `data` values become the base64 form of the placeholder, so typed clients can still decode them. Every value under `data` and `stringData` of a Secret is replaced, whatever the detector or the allowlist says about it. The copy in the last-applied annotation of a Secret is also replaced, but its values are the plain placeholder, not the base64 form.
- Object keys go through the detector too. The managed fields of a pod hold its IP addresses in keys such as `k:{"ip":"10.0.0.1"}`.
- The proxy scans `/openapi/*` JSON bodies, because a CRD schema can hold a credential in an example or default. In the `/openapi/v3` index, the links with their content hashes skip the detector.
- `kubectl explain` through the proxy needs OpenAPI v3. The proxy asks the API server for JSON only, so the fallback of `kubectl explain` to the protobuf form of OpenAPI v2 does not work.
- A watch is redacted one event at a time. An event that does not decode, or that is over a limit, ends the stream with one `ERROR` event from the proxy.
- Response headers go through an allowlist. `Warning` is not on it, because an admission webhook writes free text into it. `Location` is not on it, and a redirect returns 502.

### Pod logs

- The response stage sends each `pods/log` response through the line redactor with the detector of the session. The response must have `Content-Type` `text/plain`, or `application/json` for an error Status. Any other content type returns 502.
- The proxy buffers by line and flushes each line.
- A private key block is held from its BEGIN line to its END line, up to 64 KiB or 200 lines. On a limit, stream end or disconnect, the proxy drops the block and writes a marker.
- `kubectl logs --tail` can start inside a key, after the BEGIN line. So a whole line of exactly 64 base64 characters, or exactly 70 for an OpenSSH key, becomes `[REDACTED]`, as do the next shorter base64 line and any END line after it. With `timestamps=true`, these rules apply to the text after the timestamp. White space around the line does not count. Plain `wick` does not change.
- An END line closes a held block only when its label is the label of the BEGIN line. After a dropped block, base64 lines stay redacted until that END line.
- Lines are capped at 1 MiB after redaction.
- A client disconnect cancels the upstream request. The last partial line goes through the redactor.
- With `limitBytes`, the API server can cut the last line inside a secret. The proxy then drops a last line that has no newline and writes a marker.

### Tokenize

- `--tokenize` gives stable tokens, so the agent can tell two secrets apart.
- The session key and token map stay in memory. Nothing goes to the keychain or disk unless the user passes `--save-tokens FILE`.
- The token map is limited to 100k entries and 32 MiB of values and tokens. Past a limit, new values become plain `[REDACTED]`. Values that already have a token keep it.
- The token map keys each token by rule and value. One value that two rules find gets two tokens.
- A Secret value that the proxy masks by its position gets a `[KUBERNETES-SECRET-N]` token. The same string found by a detector rule in other text, such as a log line or an API error message, gets a separate token. So a Secret token does not link to text that the API server or a pod echoes.
- The data field of a Secret and the last-applied annotation give the same value the same token.
- One rule and value map to one token when responses run at the same time. A race test proves this.

### Limits

| Limit | Starting value |
|---|---|
| Response body | 64 MiB |
| Watch event | 8 MiB |
| Regular requests in flight | 32 |
| Watches and log follows in flight | 64, separate from regular requests |
| Total in-flight response bytes | 128 MiB of upstream body, for buffered JSON bodies and watch streams only |
| Redaction time | 10 seconds plus 5 seconds for each MiB of input, for each body, watch event and log line |
| Redactions past their time limit that still run | 4 |
| Session connections | 256 |
| Idle connection | 2 minutes |

The in-flight byte counter covers the JSON bodies that the proxy reads whole, and the watch bytes that the proxy has read from the upstream but the agent does not have yet, including an event that is not complete. Pod logs and `/healthz` bodies do not count toward it. It is not a cap on all upstream body bytes.

Over a request limit, the proxy returns 429. A body over the body limit returns 502. Watches and log follows hold a slot for their whole life, so a separate cap keeps short reads working. The values are estimates. Running out of memory ends the session, which fails closed.

The request limits count responses in progress, from the moment the upstream headers arrive until the agent has the body.

A redaction that does not finish in time fails closed. A buffered body returns 502. A watch ends with one `ERROR` event. A log stream ends with the line `[wick: the log stream was stopped: the redaction did not finish in time]`. The agent never receives the input of that redaction. The time limit starts when the input is in memory, so a slow API server does not count toward it. `/healthz` bodies and the text of proxy errors are small and have no time limit.

Go cannot stop a regular expression match, so a redaction past its time limit runs to its end. It keeps its response slot and its in-flight bytes until then. While 4 such redactions run, a new response returns 429, and a watch or log stream that needs a redaction ends as above.

`BenchmarkList10k` redacts about 1.5 MB per second on an Apple M1 Max. At that rate, a 29 MiB list takes about 21 seconds of its 157-second limit, and a 64 MiB body takes about 46 seconds of its 330-second limit. A 1 MiB log line has 15 seconds.

The in-flight limit comes from a benchmark with a list of 10k items (5000 pods and 5000 Secrets, 29 MiB). The proxy redacts list items one at a time. The benchmark samples the heap of the whole test process for this one workload, and the peak was about 9 times the body size. Scaled to 128 MiB of bodies in flight, that gives about 1.2 GiB. This figure is an estimate from the benchmark, not a measured limit on the memory of the response stage.

## Commands

- `wick run` and `wick proxy` accept `--kubeconfig`, `--context`, `--cluster` and `--user`. kubectl rejects flags placed before a plugin name, so these flags go after `wick`.
- With no `--context`, the proxy uses the current context and prints the cluster name.
- The derived kubeconfig keeps the source context name and namespace, and contains only that context. `--context other` then fails instead of reaching another cluster.
- At start, `wick` warns on stderr if the identity can read Secrets cluster-wide or is cluster-admin. The check uses raw JSON requests. The warning does not block.
- The agent stays in the process group of `wick`. A child in its own group stopped with SIGTTIN when it read from the terminal. Ctrl-C reaches both processes, and `wick` waits for the agent. `SIGTERM` and `SIGHUP` sent to `wick` go to the agent.
- `wick run` exits with the agent's exit code. Failures in `wick` exit 2 with a `wick:` line on stderr. If the proxy stops, `wick` ends the agent and exits 2. Processes that the agent started lose access through the dead port.
- `--audit FILE` writes one JSON line for each request, with no values. The first line records the SHA-256 hash of the policy file in use. `wick` opens the file without following a symbolic link and creates it with mode 0600. On Unix, the file must be a regular file of the user, and the group and other users must not have write permission. Otherwise `wick` exits 2 before the agent starts. A device such as `/dev/stderr` is not a regular file.
- When the agent exits, `wick run` prints the request, denied and redacted counts on stderr. With 0 requests, it prints a notice that the agent did not use the proxy and may have used the real kubeconfig.
- `wick run` removes `WICK_KEY` from the environment of the agent.
- `KUBECACHEDIR` points at a session directory that `wick` removes at exit. kubectl support for this variable is not yet tested.
- The stderr of a kubeconfig exec plugin goes to the stderr of `wick` unchanged, because login prompts need it. The identity check runs before the agent starts, so a login prompt at start does not compete with the agent for the terminal. The start waits for the identity check for at most 2 minutes, or until a signal arrives, and then exits 2. client-go runs the plugin without a context, so `wick` cannot stop it. A Ctrl-C from the terminal reaches the plugin too, because it is in the same process group. Otherwise the plugin runs until it exits.
- `wick run` and `wick proxy` drop all client-go log output. After an upstream 401, client-go logs the error of the credential refresh, and that error can quote the output of an exec plugin. The proxy already reports upstream failures to the agent with fixed or redacted text.
- With `--save-tokens`, the key comes from the system keychain only. The agent can read the environment and the command line of `wick`, so `--key` and `WICK_KEY` do not apply. The agent runs as the same user, so it can still run `wick --rehydrate --token-file FILE` with the key from the keychain. This is a deliberate bypass, like the use of the real kubeconfig.
- `wick` ignores SIGINT and SIGQUIT, because the terminal sends them to the agent directly. A SIGINT or SIGQUIT sent to the PID of `wick` alone does not reach the agent.
- A SIGKILL of `wick` leaves the session directory, with a token and a CA that no longer work, and the agent keeps running. Access fails closed.
- In proxy mode, the `style` key of the global configuration does not apply. Every value becomes the standard placeholder, or a token with `--tokenize`. The `hash` style gives the same unkeyed hash for the same value, so the agent could confirm a guess of a weak value.

## Packaging

- When invoked as `kubectl-wick`, the binary changes only help text and command names.
- Homebrew and `install.sh` add a `kubectl-wick` symlink.
- GoReleaser's `krews` section publishes the manifest to `krypsis-io/krew-index`. This needs that repository and a wider app token scope in `krypsis-io/.github`.
- A `kubectl_complete-wick` script gives tab completion.

## Testing

- `test/e2e`, behind the build tag `e2e`, runs on a kind cluster. A separate workflow, `.github/workflows/e2e.yml`, runs it on pull requests that change `format/`, `detect/` or the proxy. GitHub path filters apply to a whole workflow, so it cannot be a job in `pr.yml`. A kind job measured 57 to 71 seconds on `ubuntu-latest`.
- The test generates its secrets at run time. It fails if any secret value is in the output.
- A test that only checks for leaks passes on empty output or on all errors. So each sample must also succeed, be non-empty, and keep diagnostic strings: namespace, image, `CrashLoopBackOff`, exit code.
- `logs --previous` can return `unable to retrieve container logs` right after the first restart on kind. The test retries, and fails if real lines never arrive.
- Unit tests use `httptest` upstreams and fixtures captured from a real API server: lists, watch events, Tables, logs and recorded `kubectl` request headers.

## Build order

| Issue | Part | Depends on |
|---|---|---|
| #56 | End-to-end test on kind | |
| #57 | Parse the last-applied annotation | |
| #58 | Config proxy mode | |
| #59 | Proxy core: session, request, upstream | #58 |
| #60 | Policy | #59 |
| #61 | Response redaction | #59, #57 |
| #62 | Log stream redaction | #59 |
| #63 | Tokenize | #61 |
| #64 | `wick run` and `wick proxy` | #56, #60, #61, #62, #63 |
| #65 | `kubectl-wick` packaging | #64 |

#56, #57 and #58 can start at the same time. #60, #61 and #62 can run in parallel after #59 if each keeps to its own files.

## Later

- An OS sandbox for the agent (`wick run --sandbox`), and the official krew listing.
- Agent hardening that goes with the sandbox: remove cloud credential variables (`AWS_*`, `GOOGLE_*`, `CLOUDSDK_*`, `AZURE_*`, `ARM_*`) from the agent environment, and set `PR_SET_DUMPABLE=0` on Linux. Without a sandbox, the agent can read the same credentials from files, and many agents need these variables for other tasks.
- Writes through policy, with a guard against redacted values in write bodies.
- Helm support.
- A Claude Code hook.
- A `share` command for one-off redacted output.
