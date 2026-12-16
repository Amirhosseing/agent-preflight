package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runEgress(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("egress", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	format := fs.String("format", "markdown", "markdown, json, cilium or allowlist")
	output := fs.String("output", "", "write the policy to this file")
	namespace := fs.String("namespace", "default", "namespace for the CiliumNetworkPolicy")
	selector := fs.String("selector", "", "comma-separated key=value endpoint labels")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfgs, files, err := agentpreflight.Analyze(*path, featureOptions(*home, *exclude, *changedOnly, *since))
	if err != nil {
		fmt.Fprintln(stderr, "agent-preflight:", err)
		return 2
	}
	graph := agentpreflight.BuildGraph(*path, cfgs, files)
	report := agentpreflight.BuildEgress(graph)
	var data []byte
	switch *format {
	case "markdown":
		data = []byte(renderEgressMarkdown(report))
	case "json":
		data = renderJSON(report)
	case "cilium":
		data = []byte(agentpreflight.CiliumPolicy(report, *namespace, selectorMap(*selector)))
	case "allowlist":
		data = []byte(agentpreflight.Allowlist(report))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use markdown, json, cilium or allowlist\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write egress policy")
		return 2
	}
	return 0
}

func renderEgressMarkdown(report agentpreflight.EgressReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Agent egress: `%s`\n\n", report.Target)
	if len(report.Hosts) == 0 {
		b.WriteString("No network endpoints were inferred from the discovered configs.\n")
		return b.String()
	}
	b.WriteString("| Host | Ports | Servers | Sensitive filesystem |\n| --- | --- | --- | --- |\n")
	for _, host := range report.Hosts {
		var ports []string
		for _, port := range host.Ports {
			ports = append(ports, fmt.Sprintf("%d", port))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %t |\n",
			mdCell(host.Host), strings.Join(ports, ", "), mdCell(strings.Join(host.Servers, ", ")), host.Sensitive)
	}
	if len(report.Risks) > 0 {
		b.WriteString("\n### Data-exposure paths\n\n")
		for _, risk := range report.Risks {
			b.WriteString("- " + risk + "\n")
		}
	}
	return b.String()
}
