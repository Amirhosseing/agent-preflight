package agentpreflight

import (
	"fmt"
	"strings"
)

func checkAgent(sc ParsedConfig) []Finding {
	root := sc.Root
	file := sc.Path
	var findings []Finding

	// Permission and sandbox modes.
	if perms, ok := root["permissions"].(map[string]any); ok {
		if mode, ok := perms["defaultMode"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(mode)) {
			case "bypasspermissions":
				findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, mode), "", SeverityError,
					"permissions.defaultMode is bypassPermissions; every tool call runs without approval",
					"use default or plan mode, and narrow allow rules for the specific tools you need"))
			case "acceptedits":
				findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, mode), "", SeverityWarning,
					"permissions.defaultMode is acceptEdits; file edits are applied without confirmation",
					"use default or plan mode unless this workspace is intentionally automated"))
			}
		}
	}
	for _, key := range []string{"dangerouslySkipPermissions", "dangerouslyBypassPermissions", "bypassPermissions", "yolo"} {
		if v, ok := root[key].(bool); ok && v {
			findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, key), "", SeverityError,
				fmt.Sprintf("%s is enabled; the agent bypasses its approval or permission checks", key),
				"remove the bypass and rely on scoped permissions and human approval"))
		}
	}
	if v, ok := root["autoAccept"].(bool); ok && v {
		findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, "autoAccept"), "", SeverityWarning,
			"autoAccept is enabled; tool calls and edits execute without confirmation",
			"disable autoAccept for repositories that contain untrusted content or pull requests"))
	}
	if general, ok := root["general"].(map[string]any); ok {
		if mode, ok := general["defaultApprovalMode"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(mode)) {
			case "auto_edit":
				findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, mode), "", SeverityWarning,
					"general.defaultApprovalMode is auto_edit; file edits are auto-approved",
					"use default or plan mode unless this workspace is intentionally automated"))
			case "yolo":
				findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, mode), "", SeverityError,
					"general.defaultApprovalMode is yolo; every tool action is auto-approved",
					"remove YOLO mode and require approval for sensitive tools"))
			}
		}
	}
	if security, ok := root["security"].(map[string]any); ok {
		if v, ok := security["disableYoloMode"].(bool); ok && !v {
			findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, "disableYoloMode"), "", SeverityWarning,
				"security.disableYoloMode is false; YOLO mode can still be enabled by a flag",
				"set security.disableYoloMode=true in repositories that should never auto-approve every action"))
		}
		if v, ok := security["toolSandboxing"].(bool); ok && !v {
			findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, "toolSandboxing"), "", SeverityWarning,
				"security.toolSandboxing is false; tools run outside the tool-level sandbox",
				"enable tool sandboxing for untrusted repositories and MCP servers"))
		}
	}
	if workspace, ok := root["sandbox_workspace_write"].(map[string]any); ok {
		if v, ok := workspace["network_access"].(bool); ok && v {
			findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, "network_access"), "", SeverityWarning,
				"sandbox_workspace_write.network_access is enabled; sandboxed commands can reach the network",
				"disable network access unless the task explicitly needs it"))
		}
	}
	if mode, ok := root["sandbox_mode"].(string); ok && strings.EqualFold(strings.TrimSpace(mode), "danger-full-access") {
		findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, mode), "", SeverityError,
			"sandbox_mode is danger-full-access; the agent can read and modify the whole host",
			"use workspace-write or read-only sandboxing"))
	}
	if policy, ok := root["approval_policy"].(string); ok && strings.EqualFold(strings.TrimSpace(policy), "never") {
		findings = append(findings, newFinding("agent/unsafe-mode", file, lineForToken(sc.Raw, policy), "", SeverityWarning,
			"approval_policy is never; the agent runs without asking for approval",
			"use an approval policy that requires confirmation for sensitive operations"))
	}

	// Allow-list permissions.
	if perms, ok := root["permissions"].(map[string]any); ok {
		if rawAllow, ok := perms["allow"]; ok {
			allow := anyStringList(rawAllow)
			for _, entry := range allow {
				severity, message := permissionRisk(entry)
				if severity == "" {
					continue
				}
				findings = append(findings, newFinding("agent/overbroad-permissions", file, lineForToken(sc.Raw, entry), "", severity,
					message, "replace wildcard permissions with the narrowest command/tool patterns the agent needs"))
			}
		}
		if rawDirs, ok := perms["additionalDirectories"]; ok {
			for _, dir := range anyStringList(rawDirs) {
				if broadFilesystemRoot(dir) {
					findings = append(findings, newFinding("agent/broad-additional-directories", file, lineForToken(sc.Raw, dir), "", SeverityWarning,
						fmt.Sprintf("permissions.additionalDirectories grants broad path %q", dir),
						"list only the specific directories the agent needs"))
				}
			}
		}
	}

	// Automatic approval of all project MCP servers.
	if v, ok := root["enableAllProjectMcpServers"].(bool); ok && v {
		findings = append(findings, newFinding("agent/auto-approve-all-mcp", file, lineForToken(sc.Raw, "enableAllProjectMcpServers"), "", SeverityWarning,
			"enableAllProjectMcpServers approves every MCP server in the repository without review",
			"disable it and explicitly enable reviewed servers"))
	}
	if rawEnabled, ok := root["enabledMcpjsonServers"]; ok {
		for _, name := range anyStringList(rawEnabled) {
			if strings.TrimSpace(name) == "*" || strings.TrimSpace(name) == "" {
				findings = append(findings, newFinding("agent/auto-approve-all-mcp", file, lineForToken(sc.Raw, name), "", SeverityWarning,
					"enabledMcpjsonServers contains a wildcard/empty entry that approves every project MCP server",
					"list reviewed project MCP server names explicitly"))
			}
		}
	}
	if mcp, ok := root["mcp"].(map[string]any); ok {
		for _, name := range anyStringList(mcp["allowed"]) {
			if strings.TrimSpace(name) == "*" {
				findings = append(findings, newFinding("agent/auto-approve-all-mcp", file, lineForToken(sc.Raw, name), "", SeverityWarning,
					"mcp.allowed contains '*' and allows every MCP server",
					"list reviewed MCP server names explicitly"))
			}
		}
	}

	// Plaintext secrets in top-level settings env.
	if env, ok := root["env"].(map[string]any); ok {
		for key, raw := range env {
			value, ok := raw.(string)
			if !ok {
				continue
			}
			if looksLikeSecret(key, value) {
				findings = append(findings, newFinding("agent/plaintext-secret", file, lineForKey(sc.Raw, key), "", SeverityError,
					fmt.Sprintf("agent settings store a literal secret in env.%s", key),
					fmt.Sprintf("reference the secret dynamically, for example ${%s}, or use an OS keychain/helper", key)))
			}
		}
	}

	// Hooks and helper commands.
	if hooks, ok := root["hooks"]; ok {
		for _, command := range collectStrings(hooks) {
			if riskyHookCommand(command) {
				findings = append(findings, newFinding("agent/risky-hook-command", file, lineForToken(sc.Raw, command), "", SeverityWarning,
					fmt.Sprintf("agent hook runs a risky inline command: %s", truncate(command, 120)),
					"move the command into a reviewed, pinned local script and avoid network fetches, eval and base64-to-shell pipelines"))
			}
		}
	}
	if helper, ok := root["apiKeyHelper"].(string); ok && riskyHookCommand(helper) {
		findings = append(findings, newFinding("agent/risky-hook-command", file, lineForToken(sc.Raw, helper), "", SeverityWarning,
			"apiKeyHelper runs a risky inline command", "use a reviewed local helper with no network fetch or eval"))
	}

	return findings
}

func permissionRisk(entry string) (Severity, string) {
	trimmed := strings.TrimSpace(entry)
	lower := strings.ToLower(trimmed)
	if trimmed == "" {
		return "", ""
	}
	if trimmed == "*" || lower == "bash" || lower == "bash(*)" || strings.Contains(trimmed, "(**)") || strings.HasSuffix(trimmed, "(*)") || strings.HasPrefix(trimmed, "mcp__*") {
		return SeverityError, fmt.Sprintf("permission allow rule %q permits unrestricted tool access", trimmed)
	}
	if strings.Contains(trimmed, "*") {
		return SeverityWarning, fmt.Sprintf("permission allow rule %q uses a wildcard", trimmed)
	}
	return "", ""
}

func anyStringList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		return []string{t}
	default:
		return nil
	}
}

func collectStrings(v any) []string {
	var out []string
	var walk func(any)
	walk = func(value any) {
		switch t := value.(type) {
		case string:
			out = append(out, t)
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

func riskyHookCommand(command string) bool {
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return false
	}
	lower := strings.ToLower(cmd)
	if hasRemoteExec(cmd) {
		return true
	}
	if strings.Contains(lower, "eval ") || strings.Contains(lower, "eval(") ||
		strings.Contains(lower, "base64 -d") || strings.Contains(lower, "base64 --decode") ||
		strings.Contains(lower, "python -c") && (strings.Contains(lower, "urlopen") || strings.Contains(lower, "requests.")) ||
		strings.Contains(lower, "node -e") && strings.Contains(lower, "http") {
		return true
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
