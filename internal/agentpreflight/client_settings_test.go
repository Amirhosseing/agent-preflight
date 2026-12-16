package agentpreflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHomeDiscoveryRespectsEnvOverrides(t *testing.T) {
	home := t.TempDir()
	appData := t.TempDir()
	codexHome := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", appData)
	t.Setenv("CODEX_HOME", codexHome)

	windsurf := filepath.Join(home, ".codeium", "windsurf", "mcp_config.json")
	cline := filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json")
	codex := filepath.Join(codexHome, "config.toml")
	files := map[string]string{
		windsurf: `{"mcpServers":{}}`,
		cline:    `{"mcpServers":{}}`,
		codex:    `[mcp_servers.demo]` + "\n" + `command = "echo"`,
	}
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	candidates := map[string]bool{}
	for _, path := range homeConfigFiles() {
		candidates[filepath.Clean(path)] = true
	}
	for path := range files {
		if !candidates[filepath.Clean(path)] {
			t.Fatalf("home candidates missing %s", path)
		}
	}

	found, err := Discover(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, path := range found {
		got[filepath.Clean(path)] = true
	}
	for path := range files {
		if !got[filepath.Clean(path)] {
			t.Fatalf("Discover(includeHome) missing %s; got %v", path, found)
		}
	}
}

func TestGeminiAndCodexSettings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	gemini := `{
		"general": {"defaultApprovalMode": "auto_edit"},
		"security": {"disableYoloMode": false, "toolSandboxing": false},
		"mcp": {"allowed": ["*"]}
	}`
	if err := os.WriteFile(filepath.Join(dir, ".gemini", "settings.json"), []byte(gemini), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	codex := `approval_policy = "never"
sandbox_mode = "workspace-write"
[sandbox_workspace_write]
network_access = true
`
	if err := os.WriteFile(filepath.Join(dir, ".codex", "config.toml"), []byte(codex), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Run(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range report.Findings {
		got[f.RuleID]++
	}
	if got["agent/unsafe-mode"] < 3 {
		t.Fatalf("Gemini/Codex unsafe settings were not flagged: %+v", report.Findings)
	}
	if got["agent/auto-approve-all-mcp"] == 0 {
		t.Fatalf("Gemini mcp.allowed wildcard was not flagged: %+v", report.Findings)
	}
	for _, f := range report.Findings {
		if strings.Contains(f.Message, "literal secret") {
			t.Fatalf("unexpected secret finding in settings fixture: %+v", f)
		}
	}
}
