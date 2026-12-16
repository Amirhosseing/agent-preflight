package agentpreflight

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func fixtureDir(name string) string {
	return filepath.Join("..", "..", "testdata", "fixtures", name)
}

func TestGoldenFixtures(t *testing.T) {
	t.Parallel()
	valid, err := Run(fixtureDir("valid"), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(valid.Findings) != 0 {
		t.Fatalf("valid fixtures produced findings: %+v", valid.Findings)
	}
	invalid, err := Run(fixtureDir("invalid"), false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range invalid.Findings {
		got[f.RuleID] = true
	}
	want := map[string]bool{}
	for _, r := range Rules() {
		want[r.ID] = true
	}
	if len(got) != len(want) {
		t.Fatalf("rule coverage mismatch: got %v, want %v", keys(got), keys(want))
	}
	for id := range want {
		if !got[id] {
			t.Fatalf("invalid fixture did not trigger %s (got %v)", id, keys(got))
		}
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestDiscoverAndJSONC(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	content := `{
  // comments and trailing commas are common in VS Code JSONC
  "servers": {
    "local": { "command": "node", "args": ["./server.js"], },
  },
}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "ignored"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "ignored", ".mcp.json"), []byte(`{"mcpServers":{"x":{"command":"node"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Run(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Files) != 1 || !strings.HasSuffix(report.Files[0], ".mcp.json") {
		t.Fatalf("files=%v", report.Files)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("findings=%+v", report.Findings)
	}
}

func TestOutputFormats(t *testing.T) {
	t.Parallel()
	report := Report{
		Target: ".",
		Files:  []string{".mcp.json"},
		Findings: []Finding{
			{RuleID: "mcp/remote-plain-http", Title: "Remote MCP endpoint uses HTTPS", Severity: SeverityWarning,
				Message: "uses http with <unsafe> & \"quoted\"", Suggestion: "use https", File: ".mcp.json", Line: 3, Server: "remote"},
			{RuleID: "mcp/plaintext-secret", Title: "MCP credentials are not stored in plaintext", Severity: SeverityError,
				Message: "literal token", File: ".mcp.json", Line: 4, Server: "remote"},
		},
	}
	var jbytes bytes.Buffer
	if err := WriteJSON(&jbytes, report); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Summary  Summary   `json:"summary"`
		Findings []Finding `json:"findings"`
	}
	if err := json.Unmarshal(jbytes.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if decoded.Summary.Errors != 1 || decoded.Summary.Warnings != 1 || len(decoded.Findings) != 2 {
		t.Fatalf("decoded=%+v", decoded)
	}
	var code bytes.Buffer
	if err := WriteCodeClimate(&code, report); err != nil {
		t.Fatal(err)
	}
	var issues []map[string]any
	if err := json.Unmarshal(code.Bytes(), &issues); err != nil || len(issues) != 2 {
		t.Fatalf("CodeClimate: %v %s", err, code.String())
	}
	var csvBuf bytes.Buffer
	if err := WriteCSV(&csvBuf, report); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("CSV rows=%v err=%v", rows, err)
	}
	var htmlBuf bytes.Buffer
	if err := WriteHTML(&htmlBuf, report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(htmlBuf.String(), "<unsafe>") || !strings.Contains(htmlBuf.String(), "&lt;unsafe&gt;") {
		t.Fatalf("HTML not escaped:\n%s", htmlBuf.String())
	}
	doc := SARIF(report)
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 || len(doc.Runs[0].Tool.Driver.Rules) != len(Rules()) {
		t.Fatalf("SARIF structure is incomplete")
	}
	var ann bytes.Buffer
	if err := WriteGitHubAnnotations(&ann, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ann.String(), "::warning file=.mcp.json,line=3,title=agent-preflight mcp/remote-plain-http::") {
		t.Fatalf("annotations=%q", ann.String())
	}
}

func TestBaseline(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.Local)
	findings := []Finding{
		{RuleID: "mcp/remote-plain-http", File: ".mcp.json", Server: "remote"},
		{RuleID: "mcp/plaintext-secret", File: ".mcp.json", Server: "remote"},
	}
	b := GenerateBaseline(findings, now.AddDate(0, 0, 30), "accepted")
	if len(b.Entries) != 2 || b.Entries[0].Expires != "2027-01-15" {
		t.Fatalf("entries=%+v", b.Entries)
	}
	remaining, suppressed, expired := b.Apply(findings, now)
	if len(remaining) != 0 || suppressed != 2 || len(expired) != 0 {
		t.Fatalf("remaining=%v suppressed=%d expired=%v", remaining, suppressed, expired)
	}
	expiredB := &Baseline{Entries: []BaselineEntry{{RuleID: "a/b", Expires: "2026-01-01"}}}
	_, _, expired = expiredB.Apply(findings, now)
	if len(expired) != 1 {
		t.Fatalf("expired=%v", expired)
	}
	pruned, removed := expiredB.Prune(now)
	if len(pruned.Entries) != 0 || len(removed) != 1 {
		t.Fatalf("pruned=%+v removed=%+v", pruned, removed)
	}
	if got := b.Expiring(now, 30); len(got) != 2 {
		t.Fatalf("expiring=%+v", got)
	}
}
