package agentpreflight

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestGlobMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"*.json", "mcp.json", true},
		{"**/*.json", "a/b/mcp.json", true},
		{"**/.mcp.json", ".mcp.json", true},
		{"vendor/**", "vendor/x/y.go", true},
		{"vendor/**", "src/vendor.go", false},
		{"a/?.json", "a/b.json", true},
	}
	for _, tc := range tests {
		if got := globMatch(tc.pattern, tc.target); got != tc.want {
			t.Errorf("globMatch(%q, %q)=%v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}

func TestDiscoverExclude(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, ".mcp.json"), `{"mcpServers":{}}`)
	writeConfig(t, filepath.Join(dir, "vendor", ".mcp.json"), `{"mcpServers":{}}`)
	writeConfig(t, filepath.Join(dir, "app", ".mcp.json"), `{"mcpServers":{}}`)

	files, err := DiscoverOptions(dir, Options{Exclude: []string{"vendor/**"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		rel, _ := filepath.Rel(dir, file)
		if rel == "vendor/.mcp.json" || rel == filepath.Join("vendor", ".mcp.json") {
			t.Fatalf("excluded file was discovered: %s", file)
		}
	}
	if len(files) != 2 {
		t.Fatalf("got %d files, want 2: %v", len(files), files)
	}
}

func TestDiscoverChangedOnly(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, ".mcp.json"), `{"mcpServers":{}}`)
	writeConfig(t, filepath.Join(dir, "app", ".mcp.json"), `{"mcpServers":{}}`)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "test")
	git("add", ".")
	git("commit", "-m", "init")

	writeConfig(t, filepath.Join(dir, "app", ".mcp.json"), `{"mcpServers":{"demo":{"command":"echo"}}}`)
	files, err := DiscoverOptions(dir, Options{ChangedOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || filepath.Base(filepath.Dir(files[0])) != "app" {
		t.Fatalf("changed-only files = %v, want only app/.mcp.json", files)
	}
}

func writeConfig(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
