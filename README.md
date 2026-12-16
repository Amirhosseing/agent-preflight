# Agent Preflight

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Agent%20Preflight%20Security-blue?logo=github)](https://github.com/marketplace/actions/agent-preflight-security)
[![CI](https://github.com/Amirhosseing/agent-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agent-preflight/actions/workflows/ci.yml)
[![Docs site](https://img.shields.io/badge/docs-site-38bdf8)](https://amirhosseing.github.io/agent-preflight/)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agent-preflight)](https://github.com/Amirhosseing/agent-preflight/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/Amirhosseing/agent-preflight.svg)](https://pkg.go.dev/github.com/Amirhosseing/agent-preflight)

**Offline config preflight for AI coding agents and MCP servers.**

Agent Preflight checks Claude Code, Claude Desktop, Cursor, VS Code, Codex, Gemini CLI, Cline/Windsurf, Zed, Continue, Kiro, Amazon Q, Roo Code and OpenCode configuration before AI agents or MCP servers run. It finds dangerous launch and permission settings, unsafe MCP transports, literal credentials, overbroad filesystem access and supply-chain risks — without starting a server, executing a hook, or making a network request.

```sh
agent-preflight check -path .
```

Unlike MCP/skill scanners that execute or contact untrusted servers, Agent Preflight is a **zero-execution CI gate**. It is safe to run on pull requests, untrusted repositories and air-gapped machines.

![Agent Preflight check output showing unsafe agent and MCP settings](docs/assets/terminal-check.png)

## What it covers

| Client / format | Files detected |
| --- | --- |
| Claude Code MCP | `.mcp.json` |
| Claude Code settings | `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude.json` |
| Claude Desktop | `claude_desktop_config.json` in `~/.config/Claude/` (Linux), `~/Library/Application Support/Claude/` (macOS), `%APPDATA%\Claude\` (Windows) |
| Cursor | `.cursor/mcp.json`, `~/.cursor/mcp.json` |
| VS Code | `.vscode/mcp.json`, user-level `mcp.json` in `~/.config/Code/User/` (Linux), `~/Library/Application Support/Code/User/` (macOS), `%APPDATA%\Code\User\` (Windows) |
| Codex CLI | `.codex/config.toml`, `~/.codex/config.toml`, `$CODEX_HOME/config.toml` |
| Gemini CLI | `.gemini/settings.json`, `~/.gemini/settings.json` |
| Cline | `cline_mcp_settings.json` in VS Code `globalStorage/saoudrizwan.claude-dev/settings/` (Linux, macOS and Windows user data dirs) |
| Roo Code | `cline_mcp_settings.json` in `globalStorage/rooveterinaryinc.roo-cline/settings/` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` (user), `mcp_config.json` (workspace) |
| Zed | `~/.config/zed/settings.json`, `~/Library/Application Support/Zed/settings.json`, `%APPDATA%\Zed\settings.json` |
| Continue | `~/.continue/config.json` |
| Kiro | `~/.kiro/settings/mcp.json` |
| Amazon Q | `~/.aws/amazonq/mcp.json` |
| OpenCode | `~/.config/opencode/opencode.json`, project `opencode.json` |

JSONC (comments and trailing commas) is supported. Codex TOML (`[mcp_servers.<name>]`) is supported.
Agent settings checks also cover Gemini `general.defaultApprovalMode`, `security.disableYoloMode`, `security.toolSandboxing` and `mcp.allowed` wildcards, plus Codex `approval_policy`, `sandbox_mode` and `sandbox_workspace_write.network_access`.

## Checks

The default catalog has **20 rules** across MCP and agent settings:

- `mcp/invalid-server-definition`
- `mcp/remote-plain-http`
- `mcp/remote-unauthenticated`
- `mcp/url-credentials`
- `mcp/metadata-endpoint`
- `mcp/unpinned-launch`
- `mcp/plaintext-secret`
- `mcp/broad-filesystem-root`
- `mcp/sensitive-host-path`
- `mcp/shell-wrapper`
- `mcp/remote-code-exec`
- `mcp/tls-verification-disabled`
- `mcp/dangerous-flags`
- `mcp/auto-approve-tools`
- `agent/unsafe-mode`
- `agent/overbroad-permissions`
- `agent/auto-approve-all-mcp`
- `agent/plaintext-secret`
- `agent/risky-hook-command`
- `agent/broad-additional-directories`

Run `agent-preflight rules` for the full catalog, or `agent-preflight explain <rule-id>` for one rule with its upstream reference. See [docs/rules.md](docs/rules.md) or the searchable [docs site](https://amirhosseing.github.io/agent-preflight/).

## Quick start

Requires Go 1.27.5+ or Docker.

```sh
# Go install
go install github.com/Amirhosseing/agent-preflight/cmd/agent-preflight@latest

# Homebrew (macOS/Linux; the repo is also a tap)
brew tap Amirhosseing/agent-preflight https://github.com/Amirhosseing/agent-preflight
brew install agent-preflight

# Scoop (Windows; the repo is also a bucket)
scoop bucket add agent-preflight https://github.com/Amirhosseing/agent-preflight
scoop install agent-preflight

# install scripts
curl -fsSL https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.sh | sh
irm https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.ps1 | iex

agent-preflight check -path .
```

Scan known user-level configs in addition to the current repository:

```sh
agent-preflight check -path . -home
```

Outputs are available in text, JSON, SARIF, Markdown, Code Climate, CSV and HTML:

```sh
agent-preflight check -path . -format sarif -output agent-preflight.sarif
agent-preflight check -path . -format codeclimate -output gl-code-quality-report.json
agent-preflight check -path . -format json
```

Exit codes: `0` clean, `1` findings at or above `-fail-on` (default `error`), `2` usage or parse/discovery error.

## Workflow controls

Commit policy defaults instead of repeating flags:

```yaml
# .agent-preflight.yaml
fail-on: warning
profile: hardened            # baseline=error, hardened=warning, strict=note
exclude:
  - vendor/**
  - testdata/**
baseline: .agent-preflight-baseline.json
changed-only: true
since: origin/main
allow-empty: true
```

```sh
agent-preflight check -path . -changed-only -since origin/main
agent-preflight check -path . -exclude 'vendor/**,testdata/**'
agent-preflight doctor -path .            # show discovered files, kinds and servers
agent-preflight doctor -path . -format json
```

Inline waivers avoid regenerating a baseline for one accepted finding:

```jsonc
// agent-preflight:ignore mcp/remote-plain-http owner=@platform reason="internal" expires=2027-01-01
{"url": "http://mcp.internal.example"}
```

`agent-preflight:ignore-file RULE-ID` accepts a rule for the whole file. Use `*` as
the rule ID to accept every rule. Expired directives stop suppressing and are
reported on stderr.

## Beyond config checks

Agent Preflight also turns the same discovered configs into planning artifacts.

![Agent Preflight planning commands](docs/assets/terminal-planning.png)

**Capability graph and blast radius** — see what each server can actually reach,
then render it as text, Markdown, JSON or a standalone HTML report:

```sh
agent-preflight graph -path . -format html -output agent-graph.html
agent-preflight graph -path . -format markdown
```

![Agent capability graph with blast-radius risks and capability badges](docs/assets/capability-graph.png)

**AI-BOM / asset inventory** — emit a deterministic CycloneDX 1.6 BOM with
agents, MCP servers, package purls and model references:

```sh
agent-preflight inventory -path . -format cyclonedx -output ai-bom.cdx.json
agent-preflight inventory -path . -format markdown
```

**MCP trust review** — unpinned or untrusted launch sources, shell-wrapped
code, hidden Unicode, instruction-like tool text and schema drift:

```sh
agent-preflight trust -path . -write-baseline .agent-trust.json
agent-preflight trust -path . -baseline .agent-trust.json
```

**Egress policy generation** — derive an allowlist and a Cilium FQDN policy:

```sh
agent-preflight egress -path . -format cilium -namespace agents -output egress.yaml
agent-preflight egress -path . -format allowlist
```

**Local artifact scan** — find secrets left in AI tool transcripts, logs and
caches. Everything stays local and previews are masked:

```sh
agent-preflight artifacts
agent-preflight artifacts -path ~/.claude,~/.codex -format markdown
```

## Baseline for existing findings

Generate a baseline with expiry, owner and a reason, then use it in CI and get warned before it expires:

```sh
agent-preflight baseline -path . -days 30 -owner @platform -reason "SEC-123 accepted" -output .agent-preflight-baseline.json
agent-preflight check -path . -baseline .agent-preflight-baseline.json -warn-days 14
agent-preflight baseline -prune .agent-preflight-baseline.json -output .agent-preflight-baseline.json
```

## GitHub Action

Available on the [GitHub Marketplace](https://github.com/marketplace/actions/agent-preflight-security).
Use `@v0` for the latest 0.x release, or pin an exact tag such as `@v0.3.0`.

Docker action (Linux runners):

```yaml
name: Agent security preflight
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  agent-preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: preflight
        uses: Amirhosseing/agent-preflight@v0
        with:
          path: .
          fail-on: error
          sarif-output: agent-preflight.sarif
          github-summary: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.preflight.outputs.sarif-file }}
```

Composite action (Linux, macOS and Windows runners; no Docker), with an
optional sticky pull request comment:

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
  - uses: Amirhosseing/agent-preflight/composite@v0
    with:
      path: .
      comment: "true"
      fail-on: error
```

Inputs: `path`, `home`, `baseline`, `fail-on`, `format`, `sarif-output`, `github-summary`, `github-output`, `annotations`, `allow-empty`, `exclude`, `changed-only`, `since`; composite adds `comment`.
Outputs: `findings`, `errors`, `warnings`, `notes`, `files`, `sarif-file`.

The action emits inline GitHub annotations for findings by default.

## Release verification

Releases include `SHA256SUMS`, `SHA256SUMS.sigstore.json` and a CycloneDX SBOM.
Verify a download with cosign keyless verification:

```sh
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp 'https://github.com/Amirhosseing/agent-preflight/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

## Pre-commit

```yaml
repos:
  - repo: https://github.com/Amirhosseing/agent-preflight
    rev: v0.3.0
    hooks:
      - id: agent-preflight
```

## Example

Run against the intentionally risky example:

```sh
agent-preflight check -path examples/risky
```

It reports the metadata-service URL, plaintext token, unpinned package, unrestricted filesystem root, shell wrapper, Docker socket/SSH path exposure, dangerous flags and bypassed agent approvals.

## Design and scope

- **Offline and read-only.** No network, no MCP server launch, no hook execution.
- **Config, not content.** Agent Preflight validates deployment/settings structure. It does not scan skill prose or package code for malware; use it alongside SkillSpector, Snyk Agent Scan, Cisco MCP Scanner or a runtime firewall.
- **Deterministic rules with provenance.** Every finding points to the offending setting and suggests a concrete fix.
- **Baselines and CI-native output.** SARIF, Code Climate, GitHub annotations and expiring baselines.
- **No remote secrets needed.** Values using `${ENV}`, `env:`, `file://` or `/run/secrets/` are treated as dynamic references.

## Development

```sh
go test ./...
go vet ./...
staticcheck ./...
go build ./cmd/agent-preflight
python3 scripts/build_docs.py --binary ./agent-preflight
```

## License

MIT
