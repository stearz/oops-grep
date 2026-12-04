# secret-triage

**Find the credential. Don’t print it. Know what to do next.**

A small Go CLI for developers and platform engineers, built to accompany the talk *Risikomanagement – Der Weg zur evolutionären IT (Detection & Reaction statt nur Prevention)*. The useful question is not just “How do we stop a credential getting here?” It’s also “How quickly would we notice, and what would we do about it?”

## Build and run

Requires Go 1.25 or newer. Use an up-to-date patch release of your Go toolchain. The module has no third-party dependencies and does not need a package registry.

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -o secret-triage .
./secret-triage                     # home hotspots
./secret-triage --path ./my-project # add a project directory
./secret-triage --path . --json     # JSON on stdout, diagnostics on stderr
./secret-triage --help
```

On Windows, build and run `secret-triage.exe`. Use the latest patched Go release for your platform.

```text
[high] ~/work/demo/.env:3 · github · GITHUB_TOKEN=ghp_****
  React: Revoke the token, review account or organization audit events and replace it with a narrower credential.
```

Paths are relative to home (`~/`) or the `--path` root (`<project>/`); lines start at 1. High-risk findings sort first, then paths and line numbers. JSON includes findings, scan counts, and the next-steps link. Exit codes: `0` no findings, `1` at least one potential finding, `2` argument/output error or partial scan. An optional model failure does not invalidate the scan or suppress built-in advice.

## What gets scanned

- **Agents and MCP:** text configs under `~/.claude/`, `~/.cursor/`, and `~/.config/opencode/`, plus `~/.claude.json`, MCP files, and project OpenCode configs. Rules look for OpenAI, Anthropic, and GitHub credentials, password-bearing PostgreSQL URLs, Authorization bearer values, and common credential fields.
- **Cloud and Kubernetes:** `~/.aws/credentials`, `~/.kube/config`, and text configs under `~/.config/gcloud/` and `~/.azure/`. An embedded Kubernetes client certificate is low risk on its own; its private key or a token is high risk.
- **Projects:** `~/projects`, `~/dev`, `~/code`, `~/work` and an optional `--path`. Looks for `.env`, `.env.*`, `*.tfvars`, `*.tfvars.json`, `terraform.tfstate`, `mcp.json`, `.mcp.json`, `opencode.json` and `opencode.jsonc`. The maximum file depth is three from each scan root: `repo/config/.env` is in scope, `repo/config/local/.env` is not. Use `--path repo` to start counting at the repo. Other hotspot trees have a six-level limit.
- **Shell history:** `~/.zsh_history` and `~/.bash_history`. Only matches secret-like `export NAME=value` assignments and `Authorization: Bearer …`; never prints a command line.

The scan skips symlink entries, Git metadata, common dependency directories and agent session/log directories. It reads up to 4 MiB per candidate, skips NUL-containing files, and counts incomplete reads. It neither scans Git history nor decrypts credential stores, decodes cloud CLI caches, or follows references out to other files. Rules are heuristics rather than full YAML, JSON, shell, or HCL parsers. Unknown credential names, multiline values, and some Terraform state layouts can escape detection. A finding is a lead, not proof of exposure; a clean scan is not proof of absence.

## Network and data handling

**Default: the CLI makes no network requests.** It does not check whether tokens work, send telemetry, invoke other programs, or modify any of the scanned files. Scan trusted local directories; an OS-mounted network filesystem can generate its own network I/O when read.

Findings return masks made from fixed text (`****`, or e.g. `ghp_****`), not secret suffixes, hashes, or original lines. Recognized values and credential-shaped strings are scrubbed from displayed paths and keys, and terminal controls are escaped. Local reports still include paths and field names, so treat them as sensitive metadata. Put credentials in neither filenames nor field names; unknown secrets embedded in those strings are not reliably detectable. As with other local scanners, file contents are read into process memory; this is not protection against a compromised machine or user account.

### Optional AI triage

Use a model you’ve already downloaded and a server you control: [Ollama API](https://docs.ollama.com/api/openai-compatibility) or [LM Studio API](https://lmstudio.ai/docs/developer/openai-compat). Don't select an Ollama cloud model or an LM Studio endpoint that requires authentication. No server, API key, or model is required for the default scan.

```sh
./secret-triage --ai --model llama3.2
./secret-triage --ai --llm-url http://127.0.0.1:1234 --model YOUR_LOADED_MODEL
```

`--ai` permits one OpenAI-compatible chat-completions request, only when there are findings. Endpoints must be plain HTTP on `localhost`, `127.0.0.1`, or `[::1]`, on port `11434` (Ollama) or `1234` (LM Studio). `localhost` becomes `127.0.0.1` without DNS. No environment proxies, redirects, API keys, or arbitrary endpoint paths are accepted. Use a base address, `/v1`, or `/v1/chat/completions`.

The model sees only the first 50 findings’ **structural path, category, canonical key name, and risk**. For example, `~/work/customer/.env.prod` becomes `<project>/.env.*`; `PAYMENTS_PASSWORD` becomes `CREDENTIAL_FIELD`. No actual directory names, credential values, masks, or source lines are sent. The model picks three actions from a fixed list; its free-form text is never shown or executed. Malformed responses, unavailable servers and timeouts fall back to the rule-based advice. The client cannot control whether a local server logs, forwards, or proxies what it receives.

## React before you clean up

1. **Verify** the credential type, issuer, scope and owner without pasting the value into a ticket or chat.
2. **Revoke or rotate at the issuer.** Deleting a line from history does not invalidate a token. Replace credentials where needed and confirm the old ones are inactive.
3. **Check for use and other copies.** Review audit logs and look for backups, CI output, repos or transcripts. Preserve relevant incident evidence before cleanup.
4. **Reduce the next blast radius.** Use narrower, short-lived credentials and rescan to verify cleanup.

## Next Steps

- **Team:** Agree who owns each class of credential, who can revoke it, and where the audit trail lives. Track time from detection to revocation, not how many green scans you have.
- **CI/CD:** Pair prevention with detection in runner workspaces, build logs, and artifacts. Start with a human-reviewed alert; automate revocation only after proving circuit breakers and recovery paths. This CLI is not a full repository or artifact scanner.
- **Autonomous agents:** Give each agent a separate identity, short-lived access and narrow egress. Check configs and transcripts with purpose-built detection. Keep an independent kill switch and recovery credentials outside the agent’s reach.

For a quick audit: start with [`main.go`](main.go) for the network opt-in, [`internal/triage.go`](internal/triage.go) for the only HTTP request, and [`internal/redact.go`](internal/redact.go) for what leaves the scanner. Rules and traversal are in [`internal/rules.go`](internal/rules.go) and [`internal/scanner.go`](internal/scanner.go).

MIT; see [LICENSE](LICENSE).
