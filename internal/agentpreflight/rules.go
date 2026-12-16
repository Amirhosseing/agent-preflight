package agentpreflight

var rules = []Rule{
	{
		ID:              "mcp/invalid-server-definition",
		Title:           "MCP server definition has a usable command or URL",
		Description:     "Each MCP server must define exactly one of command (stdio server) or url (remote server); omitting both or setting both leaves the client with an unusable or ambiguous launch configuration, and a URL must parse.",
		DefaultSeverity: SeverityError,
		Reference:       "Model Context Protocol configuration schema; Claude Code, Cursor, VS Code and Codex MCP config formats",
	},
	{
		ID:              "mcp/remote-plain-http",
		Title:           "Remote MCP endpoint uses HTTPS",
		Description:     "A remote MCP server reached over plain http:// exposes tool inputs, outputs and credentials on the network. Loopback endpoints are exempted because local development commonly uses http.",
		DefaultSeverity: SeverityWarning,
		Reference:       "MCP specification transports; OWASP Agentic AI secure deployment guidance",
	},
	{
		ID:              "mcp/remote-unauthenticated",
		Title:           "Remote MCP endpoint authenticates clients",
		Description:     "A non-loopback remote MCP URL should configure an Authorization or API-key header, OAuth, or a bearer-token environment variable; otherwise anyone who can reach the URL may invoke its tools.",
		DefaultSeverity: SeverityWarning,
		Reference:       "MCP authorization specification; OWASP Agentic AI / SAFE-MCP",
	},
	{
		ID:              "mcp/url-credentials",
		Title:           "MCP URL does not embed credentials",
		Description:     "Credentials placed in an MCP URL's userinfo are written to config files, logs and process arguments. Use a headers environment reference or OAuth instead.",
		DefaultSeverity: SeverityError,
		Reference:       "MCP authorization specification; OWASP secrets management guidance",
	},
	{
		ID:              "mcp/metadata-endpoint",
		Title:           "Remote MCP URL does not target metadata or link-local addresses",
		Description:     "URLs pointing at cloud metadata services or link-local address ranges are a classic SSRF target and can leak instance credentials. Loopback and private LAN addresses are not flagged by this rule.",
		DefaultSeverity: SeverityError,
		Reference:       "OWASP SSRF Prevention Cheat Sheet; cloud instance metadata service guidance",
	},
	{
		ID:              "mcp/unpinned-launch",
		Title:           "MCP package and container launches are pinned",
		Description:     "Launching with npx/bunx/uvx/pipx without an exact version, or docker/podman with no tag or latest, lets upstream change the code executed by the agent without review. Pin exact package versions or container digests (or better, launch a local reviewed server).",
		DefaultSeverity: SeverityWarning,
		Reference:       "OSSF/OpenSSF supply-chain guidance; OWASP Agentic AI supply chain; MCP reference servers",
	},
	{
		ID:              "mcp/plaintext-secret",
		Title:           "MCP credentials are not stored in plaintext",
		Description:     "Environment values and request headers that look like credentials and are literal strings are exposed in the config file and process environment. Use ${VAR} references, a secret manager or mcp/Headers passthrough features supported by the client.",
		DefaultSeverity: SeverityError,
		Reference:       "OWASP Secrets Management Cheat Sheet; Claude/Cursor/VS Code MCP env and headers documentation",
	},
	{
		ID:              "mcp/broad-filesystem-root",
		Title:           "MCP filesystem access is not rooted at a broad filesystem root",
		Description:     "Passing /, /*, $HOME, ~ or a drive root as a server argument gives the MCP tool access to the entire host or home directory. Scope filesystem servers to the specific project or data directory they need.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Model Context Protocol security best practices; OWASP Agentic AI excessive agency",
	},
	{
		ID:              "mcp/sensitive-host-path",
		Title:           "MCP server is not granted sensitive host paths",
		Description:     "Mounting the Docker socket, SSH private keys, cloud credential files, kubeconfig or /etc/shadow into an MCP server or its container gives tools the ability to compromise the host or other systems.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Docker security guidance; OWASP Agentic AI excessive agency; MCP security best practices",
	},
	{
		ID:              "mcp/shell-wrapper",
		Title:           "MCP server is not launched through an inline shell wrapper",
		Description:     "Server commands of the form sh -c / bash -c / cmd /c / powershell -c turn configured arguments into shell source, where metacharacters, expansion and injection are harder to review and audit.",
		DefaultSeverity: SeverityWarning,
		Reference:       "OWASP OS Command Injection Defense Cheat Sheet; MCP server launch configuration",
	},
	{
		ID:              "mcp/remote-code-exec",
		Title:           "MCP launch does not fetch and execute remote code",
		Description:     "Pipelines such as curl ... | sh, wget ... | bash, Invoke-WebRequest ... | iex and bash <(curl ...) execute unpinned code from the network at every server start.",
		DefaultSeverity: SeverityError,
		Reference:       "OWASP Agentic AI supply chain; OpenSSF supply-chain security guidance",
	},
	{
		ID:              "mcp/tls-verification-disabled",
		Title:           "MCP server does not disable TLS verification",
		Description:     "NODE_TLS_REJECT_UNAUTHORIZED=0, PYTHONHTTPSVERIFY=0, GIT_SSL_NO_VERIFY=true or --insecure flags disable certificate validation for every request made by the server, enabling interception and MITM attacks.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Node.js/Python/Go TLS documentation; OWASP Transport Layer Security Cheat Sheet",
	},
	{
		ID:              "mcp/dangerous-flags",
		Title:           "MCP server does not enable dangerous sandbox or permission bypasses",
		Description:     "Flags such as --privileged, --allow-write, --no-sandbox, --dangerously-skip-permissions, --yolo and --full-access intentionally remove isolation or approvals from the server or its tools.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Docker --privileged documentation; MCP server and agent sandbox guidance",
	},
	{
		ID:              "mcp/auto-approve-tools",
		Title:           "MCP tools are not auto-approved without confirmation",
		Description:     "Non-empty autoApprove lists or true auto-approval flags let listed tools execute without user consent. Wildcard auto-approval is reported at error severity.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Cline MCP settings; OWASP Agentic AI human oversight guidance",
	},
	{
		ID:              "agent/unsafe-mode",
		Title:           "Agent does not run in an unsafe approval or sandbox mode",
		Description:     "Settings such as permissions.defaultMode=bypassPermissions, dangerouslySkipPermissions, sandbox_mode=danger-full-access, approval_policy=never and autoAccept disable human approval or sandboxing for agent actions.",
		DefaultSeverity: SeverityError,
		Reference:       "Claude Code settings documentation; Codex CLI config; Gemini CLI settings; OWASP Agentic AI oversight",
	},
	{
		ID:              "agent/overbroad-permissions",
		Title:           "Agent tool permissions are scoped",
		Description:     "Wildcard allow rules such as * or Bash(*) and broad Read(/**)/Write(**)/Edit(**) rules let the agent execute or modify anything without a prompt. Prefer deny/ask rules and narrow patterns.",
		DefaultSeverity: SeverityError,
		Reference:       "Claude Code settings permissions documentation; OWASP Agentic AI least privilege",
	},
	{
		ID:              "agent/auto-approve-all-mcp",
		Title:           "Agent does not auto-approve every project MCP server",
		Description:     "enableAllProjectMcpServers=true or a wildcard enabledMcpjsonServers entry approves every MCP server defined in a repository's .mcp.json without review, including malicious servers added in a pull request.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Claude Code MCP settings documentation; MCP security best practices",
	},
	{
		ID:              "agent/plaintext-secret",
		Title:           "Agent settings do not store credentials in plaintext",
		Description:     "Environment values in agent settings that look like API keys, tokens or passwords are literal strings and are exposed in the settings file. Use a key helper, OS keychain or dynamic environment reference.",
		DefaultSeverity: SeverityError,
		Reference:       "OWASP Secrets Management Cheat Sheet; Claude Code settings env documentation",
	},
	{
		ID:              "agent/risky-hook-command",
		Title:           "Agent hook commands do not run risky inline code",
		Description:     "Hooks and apiKeyHelper commands that fetch from the network, decode base64 into a shell, or use eval can execute attacker-controlled code on every agent event. Keep hooks deterministic and pinned to reviewed local scripts.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Claude Code hooks documentation; OWASP Agentic AI supply chain; CWE-94/CWE-95",
	},
	{
		ID:              "agent/broad-additional-directories",
		Title:           "Additional directories are scoped",
		Description:     "permissions.additionalDirectories entries rooted at /, /*, $HOME, ~ or a drive root extend agent file access to the whole host; list only the directories the agent needs.",
		DefaultSeverity: SeverityWarning,
		Reference:       "Claude Code settings permissions documentation; OWASP Agentic AI least privilege",
	},
}

// Rules returns the full rule catalog.
func Rules() []Rule { return append([]Rule(nil), rules...) }

func lookupRule(id string) Rule {
	for _, r := range rules {
		if r.ID == id {
			return r
		}
	}
	return Rule{ID: id, Title: id, DefaultSeverity: SeverityWarning}
}
