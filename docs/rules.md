# Rule catalog

`agent-preflight` validates agent and MCP configuration offline. Every rule records the upstream documentation or format it was derived from.

Run `agent-preflight rules` for the catalog and `agent-preflight explain <rule-id>` for one rule.

## mcp/invalid-server-definition

**Severity:** error  
**Title:** MCP server definition has a usable command or URL

Each MCP server must define exactly one of command (stdio server) or url (remote server); omitting both or setting both leaves the client with an unusable or ambiguous launch configuration, and a URL must parse.

**Reference:** Model Context Protocol configuration schema; Claude Code, Cursor, VS Code and Codex MCP config formats

## mcp/remote-plain-http

**Severity:** warning  
**Title:** Remote MCP endpoint uses HTTPS

A remote MCP server reached over plain http:// exposes tool inputs, outputs and credentials on the network. Loopback endpoints are exempted because local development commonly uses http.

**Reference:** MCP specification transports; OWASP Agentic AI secure deployment guidance

## mcp/remote-unauthenticated

**Severity:** warning  
**Title:** Remote MCP endpoint authenticates clients

A non-loopback remote MCP URL should configure an Authorization or API-key header, OAuth, or a bearer-token environment variable; otherwise anyone who can reach the URL may invoke its tools.

**Reference:** MCP authorization specification; OWASP Agentic AI / SAFE-MCP

## mcp/url-credentials

**Severity:** error  
**Title:** MCP URL does not embed credentials

Credentials placed in an MCP URL's userinfo are written to config files, logs and process arguments. Use a headers environment reference or OAuth instead.

**Reference:** MCP authorization specification; OWASP secrets management guidance

## mcp/metadata-endpoint

**Severity:** error  
**Title:** Remote MCP URL does not target metadata or link-local addresses

URLs pointing at cloud metadata services or link-local address ranges are a classic SSRF target and can leak instance credentials. Loopback and private LAN addresses are not flagged by this rule.

**Reference:** OWASP SSRF Prevention Cheat Sheet; cloud instance metadata service guidance

## mcp/unpinned-launch

**Severity:** warning  
**Title:** MCP package and container launches are pinned

Launching with npx/bunx/uvx/pipx without an exact version, or docker/podman with no tag or latest, lets upstream change the code executed by the agent without review. Pin exact package versions or container digests (or better, launch a local reviewed server).

**Reference:** OSSF/OpenSSF supply-chain guidance; OWASP Agentic AI supply chain; MCP reference servers

## mcp/plaintext-secret

**Severity:** error  
**Title:** MCP credentials are not stored in plaintext

Environment values and request headers that look like credentials and are literal strings are exposed in the config file and process environment. Use ${VAR} references, a secret manager or mcp/Headers passthrough features supported by the client.

**Reference:** OWASP Secrets Management Cheat Sheet; Claude/Cursor/VS Code MCP env and headers documentation

## mcp/broad-filesystem-root

**Severity:** warning  
**Title:** MCP filesystem access is not rooted at a broad filesystem root

Passing /, /*, $HOME, ~ or a drive root as a server argument gives the MCP tool access to the entire host or home directory. Scope filesystem servers to the specific project or data directory they need.

**Reference:** Model Context Protocol security best practices; OWASP Agentic AI excessive agency

## mcp/sensitive-host-path

**Severity:** warning  
**Title:** MCP server is not granted sensitive host paths

Mounting the Docker socket, SSH private keys, cloud credential files, kubeconfig or /etc/shadow into an MCP server or its container gives tools the ability to compromise the host or other systems.

**Reference:** Docker security guidance; OWASP Agentic AI excessive agency; MCP security best practices

## mcp/shell-wrapper

**Severity:** warning  
**Title:** MCP server is not launched through an inline shell wrapper

Server commands of the form sh -c / bash -c / cmd /c / powershell -c turn configured arguments into shell source, where metacharacters, expansion and injection are harder to review and audit.

**Reference:** OWASP OS Command Injection Defense Cheat Sheet; MCP server launch configuration

## mcp/remote-code-exec

**Severity:** error  
**Title:** MCP launch does not fetch and execute remote code

Pipelines such as curl ... | sh, wget ... | bash, Invoke-WebRequest ... | iex and bash <(curl ...) execute unpinned code from the network at every server start.

**Reference:** OWASP Agentic AI supply chain; OpenSSF supply-chain security guidance

## mcp/tls-verification-disabled

**Severity:** warning  
**Title:** MCP server does not disable TLS verification

NODE_TLS_REJECT_UNAUTHORIZED=0, PYTHONHTTPSVERIFY=0, GIT_SSL_NO_VERIFY=true or --insecure flags disable certificate validation for every request made by the server, enabling interception and MITM attacks.

**Reference:** Node.js/Python/Go TLS documentation; OWASP Transport Layer Security Cheat Sheet

## mcp/dangerous-flags

**Severity:** warning  
**Title:** MCP server does not enable dangerous sandbox or permission bypasses

Flags such as --privileged, --allow-write, --no-sandbox, --dangerously-skip-permissions, --yolo and --full-access intentionally remove isolation or approvals from the server or its tools.

**Reference:** Docker --privileged documentation; MCP server and agent sandbox guidance

## mcp/auto-approve-tools

**Severity:** warning  
**Title:** MCP tools are not auto-approved without confirmation

Non-empty autoApprove lists or true auto-approval flags let listed tools execute without user consent. Wildcard auto-approval is reported at error severity.

**Reference:** Cline MCP settings; OWASP Agentic AI human oversight guidance

## agent/unsafe-mode

**Severity:** error  
**Title:** Agent does not run in an unsafe approval or sandbox mode

Settings such as permissions.defaultMode=bypassPermissions, dangerouslySkipPermissions, sandbox_mode=danger-full-access, approval_policy=never and autoAccept disable human approval or sandboxing for agent actions.

**Reference:** Claude Code settings documentation; Codex CLI config; Gemini CLI settings; OWASP Agentic AI oversight

## agent/overbroad-permissions

**Severity:** error  
**Title:** Agent tool permissions are scoped

Wildcard allow rules such as * or Bash(*) and broad Read(/**)/Write(**)/Edit(**) rules let the agent execute or modify anything without a prompt. Prefer deny/ask rules and narrow patterns.

**Reference:** Claude Code settings permissions documentation; OWASP Agentic AI least privilege

## agent/auto-approve-all-mcp

**Severity:** warning  
**Title:** Agent does not auto-approve every project MCP server

enableAllProjectMcpServers=true or a wildcard enabledMcpjsonServers entry approves every MCP server defined in a repository's .mcp.json without review, including malicious servers added in a pull request.

**Reference:** Claude Code MCP settings documentation; MCP security best practices

## agent/plaintext-secret

**Severity:** error  
**Title:** Agent settings do not store credentials in plaintext

Environment values in agent settings that look like API keys, tokens or passwords are literal strings and are exposed in the settings file. Use a key helper, OS keychain or dynamic environment reference.

**Reference:** OWASP Secrets Management Cheat Sheet; Claude Code settings env documentation

## agent/risky-hook-command

**Severity:** warning  
**Title:** Agent hook commands do not run risky inline code

Hooks and apiKeyHelper commands that fetch from the network, decode base64 into a shell, or use eval can execute attacker-controlled code on every agent event. Keep hooks deterministic and pinned to reviewed local scripts.

**Reference:** Claude Code hooks documentation; OWASP Agentic AI supply chain; CWE-94/CWE-95

## agent/broad-additional-directories

**Severity:** warning  
**Title:** Additional directories are scoped

permissions.additionalDirectories entries rooted at /, /*, $HOME, ~ or a drive root extend agent file access to the whole host; list only the directories the agent needs.

**Reference:** Claude Code settings permissions documentation; OWASP Agentic AI least privilege
