package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func featureOptions(home bool, exclude string, changedOnly bool, since string) agentpreflight.Options {
	return agentpreflight.Options{
		IncludeHome: home,
		Exclude:     splitList(exclude),
		ChangedOnly: changedOnly,
		Since:       since,
	}
}

func writeOutput(path string, stdout io.Writer, data []byte) int {
	if path == "" {
		_, err := stdout.Write(data)
		if err != nil {
			return 2
		}
		return 0
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return 2
	}
	return 0
}

func selectorMap(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range splitList(raw) {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key != "" && value != "" {
			out[key] = value
		}
	}
	return out
}

func runGraph(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("graph", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	format := fs.String("format", "text", "text, json, markdown or html")
	output := fs.String("output", "", "write the report to this file")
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
	var data []byte
	switch *format {
	case "text":
		data = []byte(renderGraphText(graph))
	case "json":
		data = renderJSON(graph)
	case "markdown":
		data = []byte(renderGraphMarkdown(graph))
	case "html":
		data = []byte(renderGraphHTML(graph))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json, markdown or html\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write report")
		return 2
	}
	return 0
}

func renderGraphText(g agentpreflight.CapabilityGraph) string {
	var b strings.Builder
	hosts := 0
	for _, server := range g.Servers {
		hosts += len(server.Endpoints)
	}
	fmt.Fprintf(&b, "target: %s\nservers: %d  endpoints: %d  risks: %d\n", g.Target, len(g.Servers), hosts, len(g.Risks))
	for _, risk := range g.Risks {
		fmt.Fprintf(&b, "\n[%s] %s", strings.ToUpper(string(risk.Severity)), risk.Rule)
		if risk.Server != "" {
			fmt.Fprintf(&b, " (%s)", risk.Server)
		}
		fmt.Fprintf(&b, "\n  %s\n", risk.Message)
	}
	for _, server := range g.Servers {
		fmt.Fprintf(&b, "\n%s  [%s]\n", server.Name, server.Transport)
		fmt.Fprintf(&b, "  file: %s\n", server.File)
		if server.Spec != "" {
			fmt.Fprintf(&b, "  launch: %s (pinned=%t)\n", server.Spec, server.Pinned)
		}
		if server.AutoApprove != "" {
			fmt.Fprintf(&b, "  auto-approve: %s\n", server.AutoApprove)
		}
		for _, p := range server.Paths {
			writable := "read"
			if p.Writable {
				writable = "write"
			}
			fmt.Fprintf(&b, "  path (%s): %s\n", writable, p.Path)
		}
		for _, endpoint := range server.Endpoints {
			fmt.Fprintf(&b, "  egress: %s:%d (%s)\n", endpoint.Host, endpoint.Port, endpoint.Scheme)
		}
		if len(server.SecretKeys) > 0 {
			fmt.Fprintf(&b, "  credential keys: %s\n", strings.Join(server.SecretKeys, ", "))
		}
	}
	return b.String()
}

func renderGraphMarkdown(g agentpreflight.CapabilityGraph) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Agent capability graph: `%s`\n\n", g.Target)
	fmt.Fprintf(&b, "**%d servers · %d risks**\n\n", len(g.Servers), len(g.Risks))
	if len(g.Risks) > 0 {
		b.WriteString("| Severity | Risk | Server | Detail |\n| --- | --- | --- | --- |\n")
		for _, risk := range g.Risks {
			fmt.Fprintf(&b, "| %s | `%s` | %s | %s |\n", risk.Severity, risk.Rule, mdCell(risk.Server), mdCell(risk.Message))
		}
		b.WriteString("\n")
	}
	b.WriteString("| Server | Transport | Paths | Egress | Credentials |\n| --- | --- | --- | --- | --- |\n")
	for _, server := range g.Servers {
		var paths, egress []string
		for _, p := range server.Paths {
			suffix := ""
			if p.Writable {
				suffix = " (write)"
			}
			paths = append(paths, "`"+p.Path+"`"+suffix)
		}
		for _, ep := range server.Endpoints {
			egress = append(egress, fmt.Sprintf("`%s:%d`", ep.Host, ep.Port))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			mdCell(server.Name), server.Transport, mdCell(strings.Join(paths, ", ")),
			mdCell(strings.Join(egress, ", ")), mdCell(strings.Join(server.SecretKeys, ", ")))
	}
	return b.String()
}

func mdCell(value string) string {
	if value == "" {
		return "—"
	}
	return strings.ReplaceAll(value, "|", "\\|")
}
