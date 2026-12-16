package agentpreflight

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInlineWaivers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, ".mcp.json")
	content := `{
  // agent-preflight:ignore mcp/remote-unauthenticated reason="internal" expires=2030-01-01
  "mcpServers": {
    // agent-preflight:ignore agent/unsafe-mode expires=2000-01-01
    "demo": {}
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	findings := []Finding{
		{RuleID: "mcp/remote-unauthenticated", File: path, Line: 4},
		{RuleID: "agent/unsafe-mode", File: path, Line: 6},
		{RuleID: "mcp/plaintext-secret", File: path, Line: 4},
	}
	kept, suppressed, expired := ApplyInlineWaivers(findings, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if suppressed != 1 {
		t.Fatalf("suppressed=%d, want 1", suppressed)
	}
	if expired != 1 {
		t.Fatalf("expired=%d, want 1", expired)
	}
	if len(kept) != 2 {
		t.Fatalf("kept=%d, want 2: %+v", len(kept), kept)
	}
	for _, f := range kept {
		if f.RuleID == "mcp/remote-unauthenticated" {
			t.Fatalf("directive did not suppress finding: %+v", f)
		}
	}
}

func TestInlineFileWaiver(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	content := "# agent-preflight:ignore-file *\n{\"autoAccept\": true}\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	kept, suppressed, _ := ApplyInlineWaivers([]Finding{
		{RuleID: "agent/unsafe-mode", File: path, Line: 2},
		{RuleID: "agent/unsafe-hooks", File: path, Line: 2},
	}, time.Now())
	if suppressed != 2 || len(kept) != 0 {
		t.Fatalf("file waiver suppressed=%d kept=%d, want 2/0", suppressed, len(kept))
	}
}

func TestConfigLoadAndFind(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".agent-preflight.yaml")
	content := `fail-on: warning
format: json
exclude:
  - vendor/**
baseline: .agent-preflight.baseline.json
changed-only: true
since: origin/main
profile: hardened
home: true
allow-empty: true
warn-days: 14
`
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(dir, "services", "api")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := FindConfig(nested); got != configPath {
		t.Fatalf("FindConfig=%q, want %q", got, configPath)
	}
	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FailOn != "warning" || cfg.Format != "json" || !cfg.ChangedOnly || cfg.Since != "origin/main" || !cfg.Home || !cfg.AllowEmpty || cfg.WarnDays != 14 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.Dir != dir {
		t.Fatalf("config dir=%q, want %q", cfg.Dir, dir)
	}
	opts := cfg.Options()
	if len(opts.Exclude) != 1 || opts.Exclude[0] != "vendor/**" || !opts.ChangedOnly || opts.Since != "origin/main" {
		t.Fatalf("unexpected options: %+v", opts)
	}
	if got, err := ProfileFailOn("strict"); err != nil || got != "note" {
		t.Fatalf("ProfileFailOn(strict)=%q,%v", got, err)
	}
	if _, err := ProfileFailOn("paranoid"); err == nil {
		t.Fatal("invalid profile accepted")
	}
}
