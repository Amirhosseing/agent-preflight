package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runArtifacts(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("artifacts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", "", "comma-separated artifact directories (default: known AI tool data dirs)")
	maxSizeMB := fs.Int("max-size-mb", 2, "skip files larger than this size in MB")
	maxFiles := fs.Int("max-files", 10000, "maximum files to scan")
	format := fs.String("format", "text", "text, json or markdown")
	output := fs.String("output", "", "write the report to this file")
	failOn := fs.String("fail-on", "any", "any or none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	roots := splitList(*path)
	if len(roots) == 0 {
		roots = agentpreflight.DefaultArtifactRoots()
	}
	if *maxSizeMB < 1 {
		fmt.Fprintln(stderr, "-max-size-mb must be at least 1")
		return 2
	}
	report, err := agentpreflight.ScanArtifacts(roots, int64(*maxSizeMB)<<20, *maxFiles)
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	var data []byte
	switch *format {
	case "text":
		data = []byte(renderArtifactsText(report))
	case "json":
		data = renderJSON(report)
	case "markdown":
		data = []byte(renderArtifactsMarkdown(report))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json or markdown\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write artifact report")
		return 2
	}
	if *failOn == "none" {
		return 0
	}
	if report.FindingsCount > 0 {
		return 1
	}
	return 0
}

func renderArtifactsText(report agentpreflight.ArtifactReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "roots: %d  files scanned: %d  findings: %d\n", len(report.Roots), report.FilesScanned, report.FindingsCount)
	for _, root := range report.Roots {
		fmt.Fprintf(&b, "  %s\n", root)
	}
	for _, finding := range report.Findings {
		fmt.Fprintf(&b, "\n%s  %s:%d  (%s)\n", finding.Kind, finding.File, finding.Line, finding.Preview)
	}
	if report.FindingsCount == 0 {
		b.WriteString("\nNo secret-like values found.\n")
	}
	return b.String()
}

func renderArtifactsMarkdown(report agentpreflight.ArtifactReport) string {
	var b strings.Builder
	b.WriteString("## AI artifact secret scan\n\n")
	fmt.Fprintf(&b, "**%d files scanned · %d findings**\n\n", report.FilesScanned, report.FindingsCount)
	if report.FindingsCount == 0 {
		b.WriteString("No secret-like values found.\n")
		return b.String()
	}
	b.WriteString("| Kind | File | Line | Preview |\n| --- | --- | --- | --- |\n")
	for _, finding := range report.Findings {
		fmt.Fprintf(&b, "| %s | %s | %d | `%s` |\n", finding.Kind, mdCell(finding.File), finding.Line, finding.Preview)
	}
	return b.String()
}
