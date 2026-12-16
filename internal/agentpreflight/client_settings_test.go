package agentpreflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
