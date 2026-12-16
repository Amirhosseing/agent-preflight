package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func runInventory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "repository, directory or config file")
	home := fs.Bool("home", false, "also scan known user-level configs")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only scan files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	format := fs.String("format", "text", "text, markdown, json or cyclonedx")
	output := fs.String("output", "", "write the inventory to this file")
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
	inv := agentpreflight.BuildInventory(*path, cfgs, files)
	var data []byte
	switch *format {
	case "text":
		data = []byte(renderInventoryText(inv))
	case "markdown":
		data = []byte(renderInventoryMarkdown(inv))
	case "json":
		data = renderJSON(inv)
	case "cyclonedx", "bom":
		data = renderJSON(agentpreflight.CycloneDX(inv, cfgs, version))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, markdown, json or cyclonedx\n", *format)
		return 2
	}
	if data == nil {
		return 2
	}
	if code := writeOutput(*output, stdout, data); code != 0 {
		fmt.Fprintln(stderr, "agent-preflight: write inventory")
		return 2
	}
	return 0
}

func renderInventoryText(inv agentpreflight.Inventory) string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\nclients: %s\nservers: %d  models: %d  files: %d\n",
		inv.Target, strings.Join(inv.Clients, ", "), len(inv.Servers), len(inv.Models), len(inv.Files))
	for _, server := range inv.Servers {
		line := fmt.Sprintf("\n%s  [%s]", server.Name, server.Transport)
		if server.Spec != "" {
			line += fmt.Sprintf("  %s (pinned=%t)", server.Spec, server.Pinned)
		} else if server.URL != "" {
			line += "  " + server.URL
		}
		fmt.Fprintf(&b, "%s\n  file: %s\n", line, server.File)
	}
	if len(inv.Models) > 0 {
		fmt.Fprintf(&b, "\nmodels: %s\n", strings.Join(inv.Models, ", "))
	}
	return b.String()
}

func renderInventoryMarkdown(inv agentpreflight.Inventory) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## AI inventory: `%s`\n\n", inv.Target)
	fmt.Fprintf(&b, "**%d servers · %d models · %d clients**\n\n", len(inv.Servers), len(inv.Models), len(inv.Clients))
	b.WriteString("| Server | Transport | Launch | Pinned | File |\n| --- | --- | --- | --- | --- |\n")
	for _, server := range inv.Servers {
		launch := server.Spec
		if launch == "" {
			launch = server.URL
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %t | %s |\n",
			mdCell(server.Name), server.Transport, mdCell(launch), server.Pinned, mdCell(server.File))
	}
	if len(inv.Models) > 0 {
		b.WriteString("\nModels: " + strings.Join(inv.Models, ", ") + "\n")
	}
	return b.String()
}
