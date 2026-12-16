package agentpreflight

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
)

func newFinding(id, file string, line int, server string, severity Severity, message, suggestion string) Finding {
	r := lookupRule(id)
	if severity == "" {
		severity = r.DefaultSeverity
	}
	return Finding{
		RuleID:     r.ID,
		Title:      r.Title,
		Severity:   severity,
		Message:    message,
		Suggestion: suggestion,
		File:       file,
		Line:       line,
		Server:     server,
	}
}

func checkMCP(sc ParsedConfig, server MCPServer) []Finding {
	var findings []Finding
	line := server.Line
	file := server.File
	name := server.Name
	raw := server.Raw
	if _, invalid := raw["__invalid__"]; invalid || raw == nil {
		return []Finding{newFinding("mcp/invalid-server-definition", file, line, name, SeverityError,
			fmt.Sprintf("MCP server %q is not an object", name),
			"define each MCP server as a mapping with a command or url")}
	}
	command := serverString(raw, "command")
	urlRaw := serverString(raw, "url", "serverUrl", "endpoint", "httpUrl")
	if command == "" && urlRaw == "" {
		findings = append(findings, newFinding("mcp/invalid-server-definition", file, line, name, SeverityError,
			fmt.Sprintf("MCP server %q has neither command nor url", name),
			"set command for a stdio server or url for a remote server"))
	}
	if command != "" && urlRaw != "" {
		findings = append(findings, newFinding("mcp/invalid-server-definition", file, line, name, SeverityError,
			fmt.Sprintf("MCP server %q defines both command and url", name),
			"use command for stdio or url for a remote server, not both"))
	}
	args := serverStrings(raw, "args")
	env := serverMap(raw, "env")
	headers := serverMap(raw, "headers", "http_headers")
	autoApprove := raw["autoApprove"]
	if autoApprove == nil {
		autoApprove = raw["auto_approve"]
	}
	launch := command + " " + strings.Join(args, " ")

	// Remote transport checks.
	if urlRaw != "" {
		if u, err := url.Parse(urlRaw); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			findings = append(findings, newFinding("mcp/invalid-server-definition", file, line, name, SeverityError,
				fmt.Sprintf("MCP server %q has an invalid url %q", name, urlRaw),
				"use an absolute http(s) URL with a host"))
		} else {
			host := strings.ToLower(u.Hostname())
			if u.User != nil || urlHasCredentialQuery(u) {
				findings = append(findings, newFinding("mcp/url-credentials", file, line, name, SeverityError,
					fmt.Sprintf("MCP server %q embeds credentials in its URL", name),
					"remove userinfo or credential query parameters and use a headers environment reference or OAuth"))
			}
			if kind, detail := metadataAddress(host); kind == "metadata" {
				findings = append(findings, newFinding("mcp/metadata-endpoint", file, line, name, SeverityError,
					fmt.Sprintf("MCP server %q targets cloud metadata endpoint %s", name, detail),
					"remove this endpoint; it exposes instance credentials to the tool"))
			} else if kind == "link-local" {
				findings = append(findings, newFinding("mcp/metadata-endpoint", file, line, name, SeverityWarning,
					fmt.Sprintf("MCP server %q targets link-local address %s", name, detail),
					"avoid link-local targets unless the endpoint is explicitly trusted"))
			}
			loopback := isLoopbackHost(host)
			if u.Scheme == "http" && !loopback {
				findings = append(findings, newFinding("mcp/remote-plain-http", file, line, name, SeverityWarning,
					fmt.Sprintf("MCP server %q uses plain http:// for remote host %s", name, host),
					"use https:// so tool arguments, results and credentials are encrypted in transit"))
			}
			if !loopback && !hasRemoteAuth(raw, headers) {
				findings = append(findings, newFinding("mcp/remote-unauthenticated", file, line, name, SeverityWarning,
					fmt.Sprintf("MCP server %q has no visible authentication for remote host %s", name, host),
					"configure an Authorization/API-key header, OAuth, or a bearer-token environment reference"))
			}
		}
	}

	// Launch pinning.
	if kind, spec := launchSpec(command, args); kind != "" {
		if !specPinned(kind, spec) {
			findings = append(findings, newFinding("mcp/unpinned-launch", file, line, name, SeverityWarning,
				fmt.Sprintf("MCP server %q launches %s via %s without an exact pin", name, spec, kind),
				"pin the package to an exact version, or use a reviewed local server or a container digest"))
		}
	}

	// Secrets in env and headers.
	for key, value := range env {
		if looksLikeSecret(key, value) {
			findings = append(findings, newFinding("mcp/plaintext-secret", file, lineForKey(sc.Raw, key), name, SeverityError,
				fmt.Sprintf("MCP server %q stores a literal secret in env.%s", name, key),
				fmt.Sprintf("replace env.%s with a ${%s} reference or a value from a secret manager", key, key)))
		}
	}
	for key, value := range headers {
		if looksLikeHeaderSecret(key, value) {
			findings = append(findings, newFinding("mcp/plaintext-secret", file, lineForKey(sc.Raw, key), name, SeverityError,
				fmt.Sprintf("MCP server %q has a literal secret in header %s", name, key),
				fmt.Sprintf("replace header %s with an environment reference or OAuth flow", key)))
		}
	}

	// Filesystem exposure.
	for _, arg := range args {
		if broadFilesystemRoot(arg) {
			findings = append(findings, newFinding("mcp/broad-filesystem-root", file, line, name, SeverityWarning,
				fmt.Sprintf("MCP server %q is given broad filesystem root %q", name, arg),
				"pass only the project or data directory the server needs"))
		}
		if p := sensitiveHostPath(arg); p != "" {
			findings = append(findings, newFinding("mcp/sensitive-host-path", file, line, name, SeverityError,
				fmt.Sprintf("MCP server %q is granted sensitive host path %q", name, p),
				"remove the mount or argument; do not expose host credentials, SSH keys, kubeconfig or the Docker socket to MCP tools"))
		}
	}

	if shellWrapper(command, args) {
		findings = append(findings, newFinding("mcp/shell-wrapper", file, line, name, SeverityWarning,
			fmt.Sprintf("MCP server %q is launched through an inline shell wrapper", name),
			"invoke the server binary directly and keep arguments as structured argv entries"))
	}
	if hasRemoteExec(launch) {
		findings = append(findings, newFinding("mcp/remote-code-exec", file, line, name, SeverityError,
			fmt.Sprintf("MCP server %q fetches and executes remote code at launch", name),
			"install a pinned, reviewed server package instead of piping a download into a shell"))
	}
	if tlsDisabled(env, command, args) {
		findings = append(findings, newFinding("mcp/tls-verification-disabled", file, line, name, SeverityWarning,
			fmt.Sprintf("MCP server %q disables TLS certificate verification", name),
			"remove the insecure TLS flag/environment variable and trust the correct CA certificate"))
	}
	for _, flag := range dangerousFlags(command, args) {
		findings = append(findings, newFinding("mcp/dangerous-flags", file, line, name, SeverityWarning,
			fmt.Sprintf("MCP server %q enables dangerous flag %q", name, flag),
			"remove the flag and keep the server sandboxed with least privilege"))
	}
	if approved, wildcard, tools := autoApproveInfo(autoApprove); approved {
		severity := SeverityWarning
		message := fmt.Sprintf("MCP server %q auto-approves tools without confirmation", name)
		if wildcard {
			severity = SeverityError
			message = fmt.Sprintf("MCP server %q auto-approves every tool (*)", name)
		} else if len(tools) > 0 {
			message = fmt.Sprintf("MCP server %q auto-approves tools: %s", name, strings.Join(tools, ", "))
		}
		findings = append(findings, newFinding("mcp/auto-approve-tools", file, line, name, severity, message,
			"remove autoApprove or limit it to the few tools that need no confirmation"))
	}

	return findings
}

func metadataAddress(host string) (kind, detail string) {
	h := strings.ToLower(strings.Trim(host, "[]"))
	known := map[string]bool{
		"metadata.google.internal": true, "metadata": true, "instance-data": true,
		"169.254.169.254": true, "fd00:ec2::254": true, "100.100.100.200": true,
	}
	if known[h] {
		return "metadata", h
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return "link-local", h
		}
	}
	return "", ""
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(host, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func urlHasCredentialQuery(u *url.URL) bool {
	for key, values := range u.Query() {
		k := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
		switch k {
		case "token", "access_token", "api_key", "apikey", "key", "secret", "password", "client_secret", "sig", "signature":
			for _, v := range values {
				if !isDynamicValue(v) && strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
	}
	return false
}

func hasRemoteAuth(raw map[string]any, headers map[string]string) bool {
	for key := range headers {
		k := strings.ToLower(strings.ReplaceAll(key, "_", "-"))
		if k == "authorization" || k == "proxy-authorization" || k == "cookie" ||
			strings.Contains(k, "auth") || strings.Contains(k, "token") ||
			strings.Contains(k, "api-key") || strings.HasSuffix(k, "-key") || strings.HasSuffix(k, "_key") {
			return true
		}
	}
	for _, key := range []string{"bearer_token_env_var", "bearerTokenEnvVar", "bearer_token", "bearerToken", "oauth", "auth"} {
		if v, ok := raw[key]; ok {
			switch t := v.(type) {
			case bool:
				if t {
					return true
				}
			case string:
				if strings.TrimSpace(t) != "" {
					return true
				}
			case map[string]any:
				if len(t) > 0 {
					return true
				}
			}
		}
	}
	return false
}

func lineForKey(raw []byte, key string) int {
	if line := lineForToken(raw, `"`+key+`"`); line > 0 {
		return line
	}
	return lineForToken(raw, key)
}

func isDynamicValue(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return true
	}
	if strings.Contains(v, "${") || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "%") {
		return true
	}
	lower := strings.ToLower(v)
	for _, prefix := range []string{"env:", "secret:", "vault:", "op://", "file://", "/run/secrets/", "/var/run/secrets/"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func looksLikeSecret(key, value string) bool {
	v := strings.TrimSpace(value)
	if v == "" || isDynamicValue(v) {
		return false
	}
	if v == "true" || v == "false" || v == "0" || v == "1" || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") {
		return false
	}
	lowerKey := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	secretKey := false
	for _, marker := range []string{"secret", "password", "passwd", "token", "api_key", "apikey", "access_key", "private_key", "credential", "authorization"} {
		if strings.Contains(lowerKey, marker) {
			secretKey = true
			break
		}
	}
	if secretKey {
		return true
	}
	knownPrefixes := []string{"ghp_", "gho_", "github_pat_", "sk-live_", "sk_test_", "sk-", "xoxb-", "xoxp-", "AIza", "AKIA", "-----BEGIN "}
	for _, prefix := range knownPrefixes {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	if strings.HasPrefix(v, "eyJ") && len(v) > 40 {
		return true
	}
	return false
}

func looksLikeHeaderSecret(key, value string) bool {
	if looksLikeSecret(key, value) {
		return true
	}
	v := strings.TrimSpace(value)
	if isDynamicValue(v) {
		return false
	}
	lower := strings.ToLower(v)
	return strings.HasPrefix(lower, "bearer ") && len(strings.TrimSpace(v)) > len("bearer ")
}

func broadFilesystemRoot(arg string) bool {
	arg = strings.TrimSpace(strings.Trim(arg, `"'`))
	if i := strings.LastIndex(arg, "="); i >= 0 {
		arg = arg[i+1:]
	}
	switch arg {
	case "/", "/*", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", `C:\`, "C:/", `D:\`, "D:/":
		return true
	}
	if len(arg) == 2 && arg[1] == ':' && isASCIILetter(arg[0]) {
		return true
	}
	if strings.HasPrefix(arg, "$HOME/") || strings.HasPrefix(arg, "~/") || strings.HasPrefix(arg, "/*") {
		rest := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(arg, "$HOME/"), "~/"), "/*")
		return rest == "" || rest == "*"
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func sensitiveHostPath(arg string) string {
	lower := strings.ToLower(strings.ReplaceAll(arg, "\\", "/"))
	for _, marker := range []string{
		"docker.sock", "/.ssh", "/id_rsa", "/id_ed25519", "/.aws/credentials", "/.kube/config",
		"/etc/shadow", "/etc/sudoers", "/proc/self", "/proc/1", "/var/run/docker.sock",
	} {
		if strings.Contains(lower, marker) {
			return strings.TrimSpace(strings.SplitN(arg, ":", 2)[0])
		}
	}
	return ""
}

func shellWrapper(command string, args []string) bool {
	switch strings.ToLower(filepath.Base(command)) {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh":
	default:
		return false
	}
	for _, arg := range args {
		lower := strings.ToLower(arg)
		if lower == "-c" || lower == "/c" || lower == "-command" || lower == "-encodedcommand" || lower == "-enc" {
			return true
		}
	}
	return false
}

func hasRemoteExec(s string) bool {
	lower := strings.ToLower(s)
	pipeShell := strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ") || strings.Contains(lower, "invoke-webrequest") || strings.Contains(lower, "iwr ")
	if pipeShell {
		for _, suffix := range []string{"| sh", "|sh", "| bash", "|bash", "| zsh", "|zsh", "| python", "|python", "| node", "|node", "| powershell", "|powershell", "| pwsh", "|pwsh"} {
			if strings.Contains(lower, suffix) {
				return true
			}
		}
	}
	for _, marker := range []string{"bash <(curl", "bash <(wget", "sh <(curl", "sh <(wget", "iex(", "invoke-expression", "downloadstring"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func tlsDisabled(env map[string]string, command string, args []string) bool {
	for key, value := range env {
		k := strings.ToUpper(strings.TrimSpace(key))
		v := strings.ToLower(strings.TrimSpace(value))
		switch k {
		case "NODE_TLS_REJECT_UNAUTHORIZED":
			if v == "0" || v == "false" {
				return true
			}
		case "PYTHONHTTPSVERIFY":
			if v == "0" || v == "false" {
				return true
			}
		case "GIT_SSL_NO_VERIFY":
			if v == "1" || v == "true" || v == "yes" {
				return true
			}
		}
	}
	all := strings.ToLower(command + " " + strings.Join(args, " "))
	for _, flag := range []string{"--insecure", "--skip-tls-verify", "--tls-skip-verify", "--no-verify-ssl", "--insecure-skip-tls-verify"} {
		if strings.Contains(all, flag) {
			return true
		}
	}
	return false
}

func dangerousFlags(command string, args []string) []string {
	all := append([]string{command}, args...)
	var out []string
	flags := map[string]bool{
		"--privileged": true, "--allow-write": true, "--allow-all": true, "--write": true,
		"--no-sandbox": true, "--disable-sandbox": true, "--dangerously-skip-permissions": true,
		"--yolo": true, "--unsafe": true, "--full-access": true, "--allow-dangerous": true,
		"--allow-shell": true, "--enable-shell": true,
	}
	for _, arg := range all {
		lower := strings.ToLower(strings.TrimSpace(arg))
		if flags[lower] {
			out = append(out, arg)
		}
	}
	return out
}

func autoApproveInfo(v any) (approved bool, wildcard bool, tools []string) {
	switch t := v.(type) {
	case bool:
		return t, false, nil
	case string:
		if strings.TrimSpace(t) == "" {
			return false, false, nil
		}
		return true, strings.TrimSpace(t) == "*", []string{strings.TrimSpace(t)}
	case []any:
		for _, item := range t {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				continue
			}
			s = strings.TrimSpace(s)
			if s == "*" {
				wildcard = true
			}
			tools = append(tools, s)
		}
		return len(tools) > 0, wildcard, tools
	case map[string]any:
		return len(t) > 0, false, nil
	default:
		return false, false, nil
	}
}

// launchSpec extracts the package spec of a package-runner or the image of a
// container-runner. kind is a stable label for the report.
func launchSpec(command string, args []string) (kind, spec string) {
	base := strings.ToLower(filepath.Base(command))
	switch base {
	case "npx", "bunx", "uvx", "pipx", "pnpm":
		start := 0
		if base == "pnpm" {
			if len(args) == 0 || (args[0] != "dlx" && args[0] != "exec") {
				return "", ""
			}
			start = 1
		}
		if base == "pipx" {
			if len(args) == 0 || args[0] != "run" {
				return "", ""
			}
			start = 1
		}
		skipNext := false
		for i := start; i < len(args); i++ {
			arg := args[i]
			if skipNext {
				skipNext = false
				continue
			}
			if arg == "-p" || arg == "--package" || arg == "--from" || arg == "--spec" {
				if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					return base, args[i+1]
				}
				continue
			}
			if strings.HasPrefix(arg, "-") {
				switch arg {
				case "--registry", "--cache", "--node-options":
					skipNext = true
				}
				continue
			}
			return base, arg
		}
	case "docker", "podman":
		start := 0
		if len(args) > 0 && strings.EqualFold(args[0], "container") {
			start = 1
		}
		if start >= len(args) || !strings.EqualFold(args[start], "run") {
			return "", ""
		}
		imageFlags := map[string]bool{
			"-e": true, "--env": true, "--env-file": true, "-v": true, "--volume": true, "--mount": true,
			"-p": true, "--publish": true, "-w": true, "--workdir": true, "--name": true, "--network": true,
			"--net": true, "-u": true, "--user": true, "--entrypoint": true, "--restart": true,
			"--memory": true, "-m": true, "--cpus": true, "--hostname": true, "-h": true, "--add-host": true,
			"--label": true, "-l": true, "--log-driver": true, "--tmpfs": true, "--device": true,
			"--security-opt": true, "--cap-add": true, "--cap-drop": true, "--ulimit": true,
			"--shm-size": true, "--pid": true, "--ipc": true, "--uts": true,
		}
		skipNext := false
		for i := start + 1; i < len(args); i++ {
			arg := args[i]
			if skipNext {
				skipNext = false
				continue
			}
			if strings.HasPrefix(arg, "-") {
				if imageFlags[arg] {
					skipNext = true
				}
				continue
			}
			return base + " run", arg
		}
	}
	return "", ""
}

func specPinned(kind, spec string) bool {
	if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "~") {
		return true
	}
	if strings.HasPrefix(kind, "docker") || strings.HasPrefix(kind, "podman") {
		if strings.Contains(spec, "@sha256:") {
			return true
		}
		// A registry host may contain a port (localhost:5000/image); only a
		// colon after the final slash is an image tag.
		lastSlash := strings.LastIndex(spec, "/")
		if i := strings.LastIndex(spec, ":"); i > lastSlash {
			tag := spec[i+1:]
			return tag != "" && tag != "latest"
		}
		return false
	}
	if strings.Contains(spec, "#") && len(spec[strings.LastIndex(spec, "#")+1:]) >= 7 {
		return true
	}
	version := ""
	if strings.HasPrefix(spec, "@") {
		if i := strings.LastIndex(spec, "@"); i > 0 {
			version = spec[i+1:]
		}
	} else if i := strings.LastIndex(spec, "@"); i > 0 {
		version = spec[i+1:]
	}
	if version == "" || version == "latest" || version == "next" {
		return false
	}
	for _, r := range version {
		if !(r >= '0' && r <= '9') && r != '.' && r != '-' && r != '+' {
			return false
		}
	}
	return true
}
