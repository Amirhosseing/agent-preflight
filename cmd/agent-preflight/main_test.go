package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorJSON(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{"demo":{"command":"npx","args":["pkg@1.2.3"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"doctor", "-path", dir, "-format", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("doctor exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"kind": "mcp"`) || !strings.Contains(out.String(), `"servers": 1`) {
		t.Fatalf("doctor output missing discovery details: %s", out.String())
	}
}

func TestCheckExcludeAndInlineWaiver(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config := `{
  // agent-preflight:ignore mcp/unpinned-launch reason="test"
  "mcpServers": {"demo": {"command": "npx", "args": ["pkg"]}}
}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"check", "-path", dir, "-fail-on", "warning"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("inline waiver should suppress finding: exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(errOut.String(), "inline waivers suppressed 1") {
		t.Fatalf("expected suppression notice, got: %s", errOut.String())
	}

	var excluded bytes.Buffer
	code = run([]string{"check", "-path", dir, "-exclude", "**/.mcp.json", "-allow-empty"}, &excluded, &errOut)
	if code != 0 {
		t.Fatalf("exclude should skip the file: exit=%d stderr=%s", code, errOut.String())
	}
}
