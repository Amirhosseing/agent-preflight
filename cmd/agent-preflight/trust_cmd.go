package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runTrust(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	baselinePath := fs.String("baseline", "", "trust baseline for schema drift")
	writeBaseline := fs.String("write-baseline", "", "write a trust baseline snapshot to this file")
	format := fs.String("format", "text", "text, json or markdown")
	output := fs.String("output", "", "write the report to this file")
	failOn := fs.String("fail-on", "error", "error, warning, note or none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	threshold, err := agentpreflight.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cfgs, _, err := agentpreflight.Analyze(*path, featureOptions(*home, *exclude, *changedOnly, *since))
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	if *writeBaseline != "" {
		snapshot := agentpreflight.SnapshotTrust(agentpreflight.Servers(cfgs))
		raw := renderJSON(snapshot)
		if raw == nil {
			return 2
		}
		if err := os.WriteFile(*writeBaseline, raw, 0o644); err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
		fmt.Fprintf(stderr, "trust baseline: %d server(s) written to %s\n", len(snapshot.Servers), *writeBaseline)
		if *baselinePath == "" && *format == "text" && *output == "" {
			return 0
		}
	}
	var baseline *agentpreflight.TrustBaseline
	if *baselinePath != "" {
		baseline, err = agentpreflight.LoadTrustBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintln(stderr, "agent-preflight:", err)
			return 2
		}
	}
	report := agentpreflight.ReviewTrust(*path, cfgs, baseline)
	var data []byte
	switch *format {
	case "text":
		data = []byte(renderTrustText(report))
	case "json":
		data = renderJSON(report)
	case "markdown":
		data = []byte(renderTrustMarkdown(report))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json or markdown\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write trust report")
		return 2
	}
	rank := map[agentpreflight.Severity]int{"": 0, agentpreflight.SeverityNote: 1, agentpreflight.SeverityWarning: 2, agentpreflight.SeverityError: 3}
	for _, finding := range report.Findings {
		if rank[finding.Severity] >= rank[threshold] && threshold != "" {
			return 1
		}
	}
	return 0
}

func renderTrustText(report agentpreflight.TrustReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\nservers: %d  findings: %d\n", report.Target, report.Servers, len(report.Findings))
	for _, f := range report.Findings {
		location := f.File
		if f.Server != "" {
			location += " (" + f.Server + ")"
		}
		fmt.Fprintf(&b, "\n[%s] %s\n  %s\n  at: %s\n", strings.ToUpper(string(f.Severity)), f.Rule, f.Message, location)
		if f.Suggestion != "" {
			fmt.Fprintf(&b, "  fix: %s\n", f.Suggestion)
		}
	}
	if len(report.Findings) == 0 {
		b.WriteString("\nNo trust findings.\n")
	}
	return b.String()
}

func renderTrustMarkdown(report agentpreflight.TrustReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## MCP trust review: `%s`\n\n", report.Target)
	fmt.Fprintf(&b, "**%d servers · %d findings**\n\n", report.Servers, len(report.Findings))
	if len(report.Findings) == 0 {
		b.WriteString("No trust findings.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Server | Detail |\n| --- | --- | --- | --- |\n")
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s |\n", f.Severity, f.Rule, mdCell(f.Server), mdCell(f.Message))
	}
	return b.String()
}
