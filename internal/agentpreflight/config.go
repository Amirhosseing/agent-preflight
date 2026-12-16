package agentpreflight

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true,
	"dist": true, "build": true, "target": true, ".venv": true, "venv": true,
	"__pycache__": true, ".next": true, ".cache": true,
}

// Discover returns known agent and MCP configuration files under path.
// When includeHome is set, known user-level configs in the home directory are
// included as well.
func Discover(path string, includeHome bool) ([]string, error) {
	return DiscoverOptions(path, Options{IncludeHome: includeHome})
}

func classifyPath(path string) (mcp, agent, ok bool) {
	base := strings.ToLower(filepath.Base(path))
	slash := filepath.ToSlash(path)
	lower := strings.ToLower(slash)
	dir := strings.ToLower(filepath.ToSlash(filepath.Dir(path)))
	switch base {
	case ".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json", "cline_mcp_settings.json":
		return true, false, true
	case "opencode.json", ".opencode.json":
		return true, true, true
	case ".claude.json":
		return true, true, true
	case "settings.json", "settings.local.json":
		if strings.Contains(dir, "/.claude") || strings.HasSuffix(dir, ".claude") ||
			strings.Contains(dir, "/.gemini") || strings.HasSuffix(dir, ".gemini") ||
			strings.Contains(dir, "/.zed") || strings.HasSuffix(dir, "/zed") ||
			strings.Contains(dir, "application support/zed") ||
			strings.Contains(dir, "/code/user") ||
			strings.Contains(dir, "\\code\\user") {
			return true, true, true
		}
	case "config.json":
		if strings.Contains(dir, "/.continue") || strings.HasSuffix(dir, ".continue") {
			return true, true, true
		}
	case "config.toml":
		if strings.Contains(dir, "/.codex") || strings.HasSuffix(dir, ".codex") {
			return true, true, true
		}
	case "auth.json":
		if strings.Contains(lower, ".codex") {
			return false, true, true
		}
	}
	return false, false, false
}

func homeConfigFiles() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	paths := []string{
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(home, ".claude", "settings.local.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".codex", "config.toml"),
		filepath.Join(home, ".gemini", "settings.json"),
		filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		// Claude Desktop on Linux and macOS.
		filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		// VS Code user-level MCP config and Cline's extension storage.
		filepath.Join(home, ".config", "Code", "User", "mcp.json"),
		filepath.Join(home, "Library", "Application Support", "Code", "User", "mcp.json"),
		filepath.Join(home, ".config", "Code", "User", "settings.json"),
		filepath.Join(home, "Library", "Application Support", "Code", "User", "settings.json"),
		filepath.Join(home, ".config", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
		filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
		filepath.Join(home, ".config", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "cline_mcp_settings.json"),
		filepath.Join(home, "Library", "Application Support", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "cline_mcp_settings.json"),
		// Zed, Continue and OpenCode.
		filepath.Join(home, ".config", "zed", "settings.json"),
		filepath.Join(home, "Library", "Application Support", "Zed", "settings.json"),
		filepath.Join(home, ".continue", "config.json"),
		filepath.Join(home, ".config", "opencode", "opencode.json"),
		filepath.Join(home, "Library", "Application Support", "opencode", "opencode.json"),
		// Kiro and Amazon Q user MCP configs.
		filepath.Join(home, ".kiro", "settings", "mcp.json"),
		filepath.Join(home, ".aws", "amazonq", "mcp.json"),
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		paths = append(paths,
			filepath.Join(appData, "Claude", "claude_desktop_config.json"),
			filepath.Join(appData, "Code", "User", "mcp.json"),
			filepath.Join(appData, "Code", "User", "settings.json"),
			filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
			filepath.Join(appData, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "cline_mcp_settings.json"),
			filepath.Join(appData, "Zed", "settings.json"),
			filepath.Join(appData, "opencode", "opencode.json"),
		)
	}
	if codexHome := os.Getenv("CODEX_HOME"); codexHome != "" {
		paths = append(paths, filepath.Join(codexHome, "config.toml"))
	}
	return paths
}

func sniffMCPFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".json" && ext != ".toml" {
		return false
	}
	pc, err := Load(path)
	return err == nil && pc.IsMCP
}

// Load parses one config file into a normalized representation.
func Load(path string) (ParsedConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ParsedConfig{}, fmt.Errorf("read %s: %w", path, err)
	}
	format := "json"
	if strings.EqualFold(filepath.Ext(path), ".toml") {
		format = "toml"
	}
	var root map[string]any
	if format == "toml" {
		var decoded map[string]any
		if _, err := toml.Decode(string(raw), &decoded); err != nil {
			return ParsedConfig{}, fmt.Errorf("parse %s: %w", path, err)
		}
		root, _ = normalizeTOML(decoded).(map[string]any)
	} else {
		cleaned := stripJSONC(raw)
		if err := json.Unmarshal(cleaned, &root); err != nil {
			return ParsedConfig{}, fmt.Errorf("parse %s: %w", path, err)
		}
	}
	if root == nil {
		return ParsedConfig{}, fmt.Errorf("parse %s: top-level document must be an object", path)
	}
	_, agentHint, known := classifyPath(path)
	pc := ParsedConfig{
		Path:    path,
		Raw:     raw,
		Format:  format,
		Root:    root,
		IsMCP:   hasServerMap(root),
		IsAgent: agentHint || known && looksLikeAgentSettings(root),
	}
	if hasServerMap(root) {
		pc.IsMCP = true
	}
	if looksLikeAgentSettings(root) {
		pc.IsAgent = true
	}
	for _, key := range []string{"mcpServers", "servers", "mcp_servers"} {
		entries, ok := root[key].(map[string]any)
		if !ok {
			continue
		}
		for name, rawServer := range entries {
			server := MCPServer{
				Name:   name,
				File:   path,
				Format: format,
				Line:   lineForToken(raw, name),
			}
			if m, ok := rawServer.(map[string]any); ok {
				server.Raw = m
			} else {
				server.Raw = map[string]any{"__invalid__": "server entry is not an object"}
			}
			pc.Servers = append(pc.Servers, server)
		}
	}
	sort.Slice(pc.Servers, func(i, j int) bool { return pc.Servers[i].Name < pc.Servers[j].Name })
	return pc, nil
}

func hasServerMap(root map[string]any) bool {
	for _, key := range []string{"mcpServers", "servers", "mcp_servers"} {
		if _, ok := root[key].(map[string]any); ok {
			return true
		}
	}
	return false
}

func looksLikeAgentSettings(root map[string]any) bool {
	for _, key := range []string{
		"permissions", "hooks", "enableAllProjectMcpServers", "enabledMcpjsonServers",
		"apiKeyHelper", "dangerouslySkipPermissions", "dangerouslyBypassPermissions",
		"autoAccept", "sandbox_mode", "approval_policy", "autoApprove", "auto_approve",
	} {
		if _, ok := root[key]; ok {
			return true
		}
	}
	return false
}

func normalizeTOML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeTOML(val)
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeTOML(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeTOML(val)
		}
		return out
	default:
		return v
	}
}

// stripJSONC removes comments and trailing commas while preserving line
// numbers, so JSONC-style agent configs parse with encoding/json.
func stripJSONC(raw []byte) []byte {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	out := make([]byte, 0, len(raw))
	inString, escaped := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
			out = append(out, c)
		case c == '/' && i+1 < len(raw) && raw[i+1] == '/':
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
			if i < len(raw) {
				out = append(out, '\n')
			}
		case c == '/' && i+1 < len(raw) && raw[i+1] == '*':
			i += 2
			for i+1 < len(raw) && !(raw[i] == '*' && raw[i+1] == '/') {
				if raw[i] == '\n' {
					out = append(out, '\n')
				}
				i++
			}
			i++
		default:
			out = append(out, c)
		}
	}
	// Remove commas that are followed only by whitespace and a closing bracket.
	clean := make([]byte, 0, len(out))
	inString, escaped = false, false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inString {
			clean = append(clean, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			clean = append(clean, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
		}
		clean = append(clean, c)
	}
	return clean
}

func lineForToken(raw []byte, token string) int {
	if token == "" {
		return 0
	}
	needles := []string{`"` + token + `"`, `'` + token + `'`, token}
	for _, needle := range needles {
		offset := 0
		for _, line := range strings.Split(string(raw), "\n") {
			offset++
			if strings.Contains(line, needle) {
				return offset
			}
		}
	}
	return 0
}

// Server getters tolerate the field-name differences between clients.

func serverString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func serverStrings(m map[string]any, keys ...string) []string {
	for _, key := range keys {
		v, ok := m[key]
		if !ok {
			continue
		}
		if s, ok := v.(string); ok {
			return []string{s}
		}
		list, ok := v.([]any)
		if !ok {
			continue
		}
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func serverMap(m map[string]any, keys ...string) map[string]string {
	for _, key := range keys {
		v, ok := m[key]
		if !ok {
			continue
		}
		raw, ok := v.(map[string]any)
		if !ok {
			continue
		}
		out := map[string]string{}
		for k, item := range raw {
			if s, ok := item.(string); ok {
				out[k] = s
			}
		}
		return out
	}
	return nil
}
