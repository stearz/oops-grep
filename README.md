# oops-grep

oops-grep is a command-line tool that checks common places on your computer for potential credentials, such as API tokens, passwords, and private keys. It shows where each finding was detected, masks the value, and suggests what to do next. Scans run entirely offline and leave your files untouched.

The tool accompanies the talk *Risk Management: The Path to Evolutionary IT (Detection and Response Beyond Prevention)*.

## Install

Choose one of these options.

### Homebrew (macOS and Linux)

If you already use Homebrew, open a terminal and run:

```sh
brew install stearz/tap/oops-grep
```

If Homebrew asks you to trust the formula, run `brew tap stearz/tap` and `brew trust --formula stearz/tap/oops-grep`, then repeat the install command. To update an existing installation, run `brew update` followed by `brew upgrade stearz/tap/oops-grep`.

### Download a binary (Windows, macOS, and Linux)

1. Open the [latest GitHub release](https://github.com/stearz/oops-grep/releases/latest) and find **Assets**.
2. Download the archive for your operating system and processor. Choose `arm64` for Apple Silicon Macs and other ARM64 devices. Choose `amd64` for Intel Macs and most Windows or Linux PCs with Intel or AMD processors.
3. Extract the archive and open a terminal in the folder containing the program. On Windows, open that folder in File Explorer, type `powershell` in the address bar, and press Enter. On macOS or Linux, type `cd ` with a space in Terminal, drag the extracted folder into Terminal, then press Enter.
4. On macOS or Linux, run `chmod +x ./oops-grep` if the program lacks execute permission.

### Build or run from source

Install [Go](https://go.dev/dl/) 1.25 or newer. On the repository page, choose **Code → Download ZIP** and extract it, or use `git clone` if you have Git. Open a terminal in the folder containing `go.mod`.

- Run `go build .` to create `oops-grep` or `oops-grep.exe`.
- Run `go run .` to start the tool directly from source.

## Usage

Run the command that matches your installation. With no arguments, oops-grep scans common locations in your home folder.

| Installation | Command |
| --- | --- |
| Homebrew | `oops-grep` |
| Downloaded or built on macOS or Linux | `./oops-grep` |
| Downloaded or built on Windows (PowerShell) | `.\oops-grep.exe` |
| Run from source | `go run .` |

To check only one folder, add `--project-only --path` and the folder path in quotes. Replace `./my-project` with the folder you want to scan.

```sh
oops-grep --project-only --path "./my-project"
```

Use `--path` alone to add the folder to the regular home scan. Add `--help` to see all options.

### Read the report

Start with **HIGH** entries. Use the file and line number to find the original entry locally. The stars hide the value. Confirm whether the finding is a real credential before taking action.

```text
oops-grep scan report
1 file scanned · 1 potential finding

Findings
  ~/work/demo/.env
    [HIGH] line 3 · github · GITHUB_TOKEN=ghp_****
      React: Revoke the token, review account or organization audit events and replace it with a narrower credential.

Next steps
  https://github.com/stearz/oops-grep#next-steps
```

Paths start with `~/` for your home folder or `<project>/` for the folder passed to `--path`. Line numbers start at 1. The text report groups findings by file and shows higher-risk files first.

### Use in scripts

Add `--json` for a report that scripts can read. It lists findings by risk, path, and line number, along with scan counts and any reported scan issues. A completed scan returns exit code `0` even when it reports findings. Add `--fail-on-findings` to return `1` for findings in a completed scan. Argument errors, output errors, and partial scans return `2`. Use the built binary when you need the exact exit code, since `go run` reports its own failure status.

## React before you clean up

1. **Verify** the credential type, issuer, scope and owner without pasting the value into a ticket or chat.
2. **Revoke or rotate at the issuer.** Deleting a line from history does not invalidate a token. Replace credentials where needed and confirm the old ones are inactive.
3. **Check for use and other copies.** Review audit logs and look for backups, CI output, repos or transcripts. Preserve relevant incident evidence before cleanup.
4. **Reduce the next blast radius.** Use narrower, short-lived credentials and rescan to verify cleanup.

## Next steps

- **Team:** Agree who owns each class of credential, who can revoke it, and where the audit trail lives. Track time from detection to revocation, not how many green scans you have.
- **CI/CD:** Pair prevention with detection in runner workspaces, build logs, and artifacts. Start with a human-reviewed alert; automate revocation only after proving circuit breakers and recovery paths. This CLI is not a full repository or artifact scanner.
- **Autonomous agents:** Give each agent a separate identity, short-lived access and narrow egress. Check configs and transcripts with purpose-built detection. Keep an independent kill switch and recovery credentials outside the agent’s reach.

## What gets scanned

- **Agents and MCP:** text configs under `~/.claude/`, `~/.cursor/`, and `~/.config/opencode/`, plus `~/.claude.json`, MCP files, and project OpenCode configs. Rules look for OpenAI, Anthropic, and GitHub credentials, password-bearing PostgreSQL URLs, Authorization bearer values, and common credential fields.
- **Cloud and Kubernetes:** `~/.aws/credentials`, `~/.kube/config`, and text configs under `~/.config/gcloud/` and `~/.azure/`. An embedded Kubernetes client certificate is low risk on its own; its private key or a token is high risk.
- **Kubeconfig discovery:** Looks up to six file levels below home and any explicit `--path` for names such as `kubeconfig`, `kubeconfig-dev.yaml`, `*.kubeconfig`, and `.kube/config-*`. It also checks the first 64 KiB of other YAML files and files named `config` for a top-level Kubernetes `v1` `Config` with a `clusters`, `contexts`, or `users` section. It scans recognized files for inline credentials. It does not evaluate `KUBECONFIG` or follow references to keys and token files.
- **Projects:** `~/projects`, `~/dev`, `~/code`, `~/work` and an optional `--path`. Looks for `.env`, `.env.*`, `*.tfvars`, `*.tfvars.json`, `terraform.tfstate`, `mcp.json`, `.mcp.json`, `opencode.json` and `opencode.jsonc`. The maximum file depth is three from each scan root: `repo/config/.env` is in scope, `repo/config/local/.env` is not. Use `--path repo` to start counting at the repo. Other hotspot trees have a six-level limit.
- **Git repositories and configuration:** Looks for `.git` markers up to six directory levels below home and any explicit `--path`. In each working tree it checks `.env`, `.env.*` and `.envrc` up to six file levels from the repo root. For a `.git` directory it also checks `.git/config` and `.git/config.worktree`. The home scan checks global Git configs at `~/.gitconfig` and `~/.config/git/config`, including file symlinks whose targets stay inside home. Git config rules look for credential-like fields, HTTPS URLs with embedded passwords or tokens (including `[url "…"]` headers for `insteadOf` rewrites), and Basic or Bearer authorization in `http.extraHeader`.
- **Shell history:** `~/.zsh_history` and `~/.bash_history`. Only matches secret-like `export NAME=value` assignments and `Authorization: Bearer …`; never prints a command line.

The scan skips dotenv templates named `.env.example` or `.env.*.example`, most symlinks, common dependency directories, and agent session/log directories. Git and Kubeconfig discovery skips common application and media directories at the top level of home. A regular `.git` file marks a working tree but its metadata pointer is ignored. The scanner reads only the named Git config files and skips Git includes, config overrides from the environment, and other Git metadata. It reads up to 4 MiB per candidate and skips NUL-containing files. Permission-denied entries are skipped silently. Other incomplete reads can make the scan partial. It neither scans Git history nor decrypts credential stores, decodes cloud CLI caches, or follows references out to other files. Rules are heuristics rather than full YAML, JSON, shell, or HCL parsers. Top-level Terraform state outputs marked sensitive are also flagged for review. Invalid state files still receive the line-based scan and are reported as partial. Unknown credential names, multiline values, and some Terraform state layouts can escape detection. A finding is a lead, not proof of exposure; a clean scan is not proof of absence.

## Offline operation and data handling

**oops-grep scans and reports entirely offline.** It reads files and writes the report locally. It makes no network requests, validates no tokens, invokes no other programs, and leaves scanned files untouched. An OS-mounted network filesystem can generate its own network I/O when read.

Findings return masks made from fixed text (`****`, or e.g. `ghp_****`), not secret suffixes, hashes, or original lines. Displayed paths scrub recognized values, their decoded JSON-compatible forms, and credential-shaped strings. Field names stay intact unless the whole name matches a known value or contains a credential signature, in which case the whole name is masked. Terminal controls are escaped. Short values are matched against whole path components so ordinary paths stay readable. Local reports still include paths and field names, so treat them as sensitive metadata. Put credentials in neither filenames nor field names; unknown secrets embedded in those strings are not reliably detectable. As with other local scanners, file contents are read into process memory; this is not protection against a compromised machine or user account.

See the [detection rules](internal/rules.go), [file traversal](internal/scanner.go), and [report redaction](internal/redact.go) for implementation details.

Licensed under the [MIT License](LICENSE).
