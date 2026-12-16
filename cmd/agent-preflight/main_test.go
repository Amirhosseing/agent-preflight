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

func TestPlanningCommands(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"model":"claude-sonnet-4","mcpServers":{"files":{"command":"npx","args":["@scope/server@1.2.3","/"]},"remote":{"url":"https://mcp.example.com/mcp"}}}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"graph", []string{"graph", "-path", dir, "-format", "json"}, `"servers"`},
		{"inventory", []string{"inventory", "-path", dir, "-format", "cyclonedx"}, `"bomFormat": "CycloneDX"`},
		{"trust", []string{"trust", "-path", dir, "-fail-on", "none"}, "servers:"},
		{"egress", []string{"egress", "-path", dir, "-format", "cilium"}, "kind: CiliumNetworkPolicy"},
		{"allowlist", []string{"egress", "-path", dir, "-format", "allowlist"}, "mcp.example.com:443"},
	}
	for _, tc := range cases {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut); code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", tc.name, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s output missing %q: %s", tc.name, tc.want, out.String())
		}
	}
	artifactDir := t.TempDir()
	key := "AKIA" + strings.Repeat("B", 16)
	if err := os.WriteFile(filepath.Join(artifactDir, "chat.jsonl"), []byte("key "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"artifacts", "-path", artifactDir}, &out, &errOut); code != 1 {
		t.Fatalf("artifacts exit=%d, want 1 (%s)", code, errOut.String())
	}
	if strings.Contains(out.String(), key) {
		t.Fatalf("artifact output leaked full secret: %s", out.String())
	}
}
