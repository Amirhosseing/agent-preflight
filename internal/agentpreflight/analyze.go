package agentpreflight

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// Analyze discovers and parses every config file without running checks.
func Analyze(path string, opts Options) ([]ParsedConfig, []string, error) {
	files, err := DiscoverOptions(path, opts)
	if err != nil {
		return nil, nil, err
	}
	cfgs := make([]ParsedConfig, 0, len(files))
	for _, file := range files {
		cfg, err := Load(file)
		if err != nil {
			return nil, nil, err
		}
		cfgs = append(cfgs, cfg)
	}
	return cfgs, files, nil
}

// ServerInfo is a normalized view of one MCP server definition.
type ServerInfo struct {
	Name        string   `json:"name"`
	File        string   `json:"file"`
	Transport   string   `json:"transport"`
	Command     string   `json:"command,omitempty"`
	Spec        string   `json:"spec,omitempty"`
	SpecKind    string   `json:"spec_kind,omitempty"`
	URL         string   `json:"url,omitempty"`
	Pinned      bool     `json:"pinned"`
	Args        []string `json:"args,omitempty"`
	EnvKeys     []string `json:"env_keys,omitempty"`
	HeaderKeys  []string `json:"header_keys,omitempty"`
	AutoApprove any      `json:"auto_approve,omitempty"`
	Raw         map[string]any
	Config      ParsedConfig
}

// Servers flattens the MCP servers found in parsed configs.
func Servers(cfgs []ParsedConfig) []ServerInfo {
	var out []ServerInfo
	for _, cfg := range cfgs {
		for _, server := range cfg.Servers {
			raw := server.Raw
			if raw == nil {
				continue
			}
			info := ServerInfo{
				Name:    server.Name,
				File:    server.File,
				Command: serverString(raw, "command"),
				URL:     serverString(raw, "url", "serverUrl", "endpoint", "httpUrl"),
				Args:    serverStrings(raw, "args"),
				AutoApprove: func() any {
					if v, ok := raw["autoApprove"]; ok {
						return v
					}
					return raw["auto_approve"]
				}(),
				Raw:    raw,
				Config: cfg,
			}
			if info.URL != "" {
				info.Transport = "remote"
			} else {
				info.Transport = "stdio"
			}
			if kind, spec := launchSpec(info.Command, info.Args); kind != "" {
				info.SpecKind = kind
				info.Spec = spec
				info.Pinned = specPinned(kind, spec)
			}
			for key := range serverMap(raw, "env") {
				info.EnvKeys = append(info.EnvKeys, key)
			}
			for key := range serverMap(raw, "headers", "http_headers") {
				info.HeaderKeys = append(info.HeaderKeys, key)
			}
			sort.Strings(info.EnvKeys)
			sort.Strings(info.HeaderKeys)
			out = append(out, info)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Host extracts the hostname from a server URL.
func (s ServerInfo) Host() string {
	if s.URL == "" {
		return ""
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// FileHash returns the SHA-256 of a config file.
func FileHash(cfg ParsedConfig) string {
	sum := sha256.Sum256(cfg.Raw)
	return hex.EncodeToString(sum[:])
}

// ClientName maps a config path to a friendly client label.
func ClientName(path string) string {
	slash := strings.ToLower(filepath.ToSlash(path))
	switch {
	case strings.Contains(slash, "/.claude") || strings.HasSuffix(slash, ".mcp.json"):
		return "Claude Code"
	case strings.Contains(slash, "claude_desktop_config.json"):
		return "Claude Desktop"
	case strings.Contains(slash, "/.cursor"):
		return "Cursor"
	case strings.Contains(slash, "/.codex"):
		return "Codex CLI"
	case strings.Contains(slash, "/.gemini"):
		return "Gemini CLI"
	case strings.Contains(slash, "/.codeium/windsurf"):
		return "Windsurf"
	case strings.Contains(slash, "saoudrizwan.claude-dev"):
		return "Cline"
	case strings.Contains(slash, "rooveterinaryinc.roo-cline"):
		return "Roo Code"
	case strings.Contains(slash, "/.continue"):
		return "Continue"
	case strings.Contains(slash, "/.kiro"):
		return "Kiro"
	case strings.Contains(slash, "/.aws/amazonq"):
		return "Amazon Q"
	case strings.Contains(slash, "opencode.json"):
		return "OpenCode"
	case strings.Contains(slash, "/.zed"):
		return "Zed"
	case strings.Contains(slash, "/code/user/settings.json"):
		return "VS Code"
	}
	return "MCP client"
}

// PackagePURL derives a package URL from a launch spec, when possible.
func PackagePURL(kind, spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(kind, "npx") || strings.HasPrefix(kind, "pnpm"):
		name, version := splitPackageVersion(spec)
		if name == "" {
			return ""
		}
		purl := "pkg:npm/" + strings.ReplaceAll(name, "@", "%40")
		if version != "" {
			purl += "@" + version
		}
		return purl
	case strings.HasPrefix(kind, "uvx") || strings.HasPrefix(kind, "pipx"):
		name, version := splitPackageVersion(spec)
		if name == "" {
			return ""
		}
		purl := "pkg:pypi/" + name
		if version != "" {
			purl += "@" + version
		}
		return purl
	case strings.HasPrefix(kind, "docker") || strings.HasPrefix(kind, "podman"):
		image := spec
		if i := strings.LastIndex(image, "@"); i > 0 {
			return "pkg:docker/" + image[:i] + "@" + image[i+1:]
		}
		return "pkg:docker/" + image
	}
	return ""
}

func splitPackageVersion(spec string) (string, string) {
	if i := strings.LastIndex(spec, "@"); i > 0 {
		return spec[:i], spec[i+1:]
	}
	return spec, ""
}

// StringValues walks a parsed document and calls fn for every string value
// under one of the given keys.
func StringValues(v any, keys map[string]bool, fn func(string)) {
	switch t := v.(type) {
	case map[string]any:
		for key, value := range t {
			if s, ok := value.(string); ok && keys[strings.ToLower(key)] {
				fn(s)
				continue
			}
			StringValues(value, keys, fn)
		}
	case []any:
		for _, item := range t {
			StringValues(item, keys, fn)
		}
	}
}

// Strings walks all string values in a document.
func Strings(v any, fn func(string)) {
	switch t := v.(type) {
	case map[string]any:
		for _, value := range t {
			Strings(value, fn)
		}
	case []any:
		for _, item := range t {
			Strings(item, fn)
		}
	case string:
		fn(t)
	}
}

// CanonicalServerHash hashes the normalized server definition for drift checks.
func CanonicalServerHash(server ServerInfo) string {
	payload := map[string]any{
		"file": filepath.ToSlash(server.File),
		"name": server.Name,
		"raw":  server.Raw,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
