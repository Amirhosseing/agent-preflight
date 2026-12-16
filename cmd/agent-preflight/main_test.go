package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCLIValidAndInvalid(t *testing.T) {
	code, out, errOut := runCLI(t, "check", "-path", filepath.Join("..", "..", "testdata", "fixtures", "valid"))
	if code != 0 || !strings.Contains(out, "No findings.") {
		t.Fatalf("valid exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, "check", "-path", filepath.Join("..", "..", "testdata", "fixtures", "invalid"))
	if code != 1 || !strings.Contains(out, "mcp/metadata-endpoint") || !strings.Contains(out, "agent/unsafe-mode") {
		t.Fatalf("invalid exit=%d out=%q err=%q", code, out, errOut)
	}
	code, _, errOut = runCLI(t, "check", "-path", filepath.Join("..", "..", "testdata", "fixtures", "invalid"), "-annotations", "-format", "json")
	if code != 1 || !strings.Contains(errOut, "::error file=") {
		t.Fatalf("annotations exit=%d err=%q", code, errOut)
	}
}

func TestCLIFormatsAndBaseline(t *testing.T) {
	dir := t.TempDir()
	code, out, errOut := runCLI(t, "check", "-path", filepath.Join("..", "..", "testdata", "fixtures", "invalid"), "-format", "codeclimate")
	if code != 1 {
		t.Fatalf("codeclimate exit=%d err=%q", code, errOut)
	}
	var issues []map[string]any
	if err := json.Unmarshal([]byte(out), &issues); err != nil || len(issues) == 0 {
		t.Fatalf("codeclimate JSON: %v %q", err, out)
	}
	baselinePath := filepath.Join(dir, "baseline.json")
	code, _, errOut = runCLI(t, "baseline", "-path", filepath.Join("..", "..", "testdata", "fixtures", "invalid"), "-days", "30", "-reason", "test", "-output", baselinePath)
	if code != 0 {
		t.Fatalf("baseline exit=%d err=%q", code, errOut)
	}
	code, out, errOut = runCLI(t, "check", "-path", filepath.Join("..", "..", "testdata", "fixtures", "invalid"), "-baseline", baselinePath)
	if code != 0 || !strings.Contains(out, "No findings.") {
		t.Fatalf("baseline check exit=%d out=%q err=%q", code, out, errOut)
	}
	code, _, _ = runCLI(t, "baseline", "-prune", baselinePath, "-output", filepath.Join(dir, "pruned.json"))
	if code != 0 {
		t.Fatalf("prune exit=%d", code)
	}
}

func TestCLIEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := runCLI(t, "check", "-path", dir)
	if code != 2 || !strings.Contains(errOut, "no agent or MCP configuration") {
		t.Fatalf("empty exit=%d err=%q", code, errOut)
	}
	code, out, _ := runCLI(t, "check", "-path", dir, "-allow-empty")
	if code != 0 || !strings.Contains(out, "No agent or MCP configuration found.") {
		t.Fatalf("allow-empty exit=%d out=%q", code, out)
	}
}

func TestCLIRulesAndExplain(t *testing.T) {
	code, out, errOut := runCLI(t, "rules", "-format", "json")
	if code != 0 || !strings.Contains(out, "mcp/invalid-server-definition") {
		t.Fatalf("rules exit=%d err=%q out=%q", code, errOut, out)
	}
	code, out, errOut = runCLI(t, "explain", "mcp/remote-plain-http")
	if code != 0 || !strings.Contains(out, "Remote MCP endpoint uses HTTPS") {
		t.Fatalf("explain exit=%d err=%q out=%q", code, errOut, out)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "testdata", "fixtures", "valid")); err != nil {
		t.Fatal(err)
	}
}
