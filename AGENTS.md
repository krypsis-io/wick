# Agent notes

These rules apply to every agent that works in this repository, in an interactive session or in an unattended run. They also apply to people.

## Kubernetes safety

- Do not use the default kubeconfig context. It can point at a real cluster.
- Run Kubernetes tests only against a throwaway cluster that the test or you created, such as kind or minikube. Give every `kubectl` command an explicit `--context` or `--kubeconfig` for that cluster.
- Do not read, print or copy credentials from `~/.kube`, `~/.aws`, `~/.config/gcloud`, `~/.azure` or the system keychain.
- If a task needs a real cluster and no throwaway cluster is available, stop and ask.

## Build and check

```sh
make build   # CGO_ENABLED=0 go build -o wick ./cmd/wick
make test    # go test -race ./...
make lint    # golangci-lint run --timeout=5m
make e2e     # go test -tags e2e ./test/e2e
```

- `make e2e` needs `kind`, `kubectl` and Docker. It creates its own kind cluster and kubeconfig, and deletes them at the end.

- Run `make test` and `make lint` before each commit. CI also runs tests on Linux, macOS and Windows, plus govulncheck, Trivy and Semgrep.
- Build a fresh binary for tests that run `wick`. The `./wick` file in the repository root can be out of date.
- Code that uses Unix process groups or signals must build on Windows. Use build tags.
- Do not commit a realistic credential literal, even a fake one. Secret scanners cannot tell it from a leak. When a test needs a realistic value, generate it when the test runs. When the format is enough, use an existing fixture such as `AKIAZ5GMHYJKLMNOPQRS` or a documented example value such as `AKIAIOSFODNN7EXAMPLE`.

## Layout

- Library: `wick.go`, `options.go`, `report.go`, `tokenmap.go` in the root package, and the `detect`, `format` and `redact` packages. These are public API.
- CLI: `cmd/wick` and `internal/`.
- Detection rules: add secret patterns to `detect/patterns/wick.toml` and PII patterns to `detect/pii.go`. Do not edit `detect/patterns/gitleaks.toml` by hand. It comes from upstream.
- Agent proxy: the design is in [docs/design/agent-proxy.md](docs/design/agent-proxy.md). Read it before you work on `internal/agentproxy`, `wick run`, `wick proxy`, `test/e2e` or the `kubectl-wick` packaging. If an issue and the design disagree, the issue is newer. Stop and ask if the difference changes security behavior.

## Commits and pull requests

- Use Conventional Commits. PRs are squash-merged, so the PR title becomes the commit and sets the version bump. See [CONTRIBUTING.md](CONTRIBUTING.md).
- wick stays on 0.x. Do not make a change that releases 1.0.0.
- release-please owns `CHANGELOG.md` and the version files. Do not edit them.
- Branch names use `<type>/<short-description>`.
- Write PR descriptions in ASD-STE100 style: short sentences, active voice, one statement in each sentence, no em dashes. State facts only: the problem, the cause and the change. Do not add rationale or claims about style. Use `## Changes` and `## Tests` sections.
- PR text, commit messages, test names and code comments must make sense to a reader who has only this repository. Do not use planning terms, review or decision IDs, or names from a chat session. Issue numbers are fine.
- Do not add attribution lines to commits or PRs.
- Add a code comment only when it explains something that the code cannot show, such as a non-obvious reason, a library pitfall or a format edge case. Exported Go identifiers keep their doc comments.

## Reviews

- CodeRabbit reviews a PR to `main` once, when it is marked ready. A push does not start another review. Comment `@coderabbitai review` to request one.
- CodeRabbit does not review Renovate PRs or PRs with the `skip-review` label automatically.
