package main

import (
	"fmt"
	"html"
	"strings"

	"github.com/Amirhosseing/agent-preflight/internal/agentpreflight"
)

func renderGraphHTML(g agentpreflight.CapabilityGraph) string {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent capability graph</title>
<style>
:root{color-scheme:dark}
body{margin:0;background:#07111f;color:#dbe7f5;font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:32px 20px 60px}
h1{color:#f8fbff;font-size:28px;margin:0 0 4px}
.sub{color:#8fa7c4;margin:0 0 24px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}
.card{background:#0d1c30;border:1px solid #1d3350;border-radius:12px;padding:14px 16px}
.card strong{display:block;color:#7dd3fc;font-size:24px}
.card span{color:#8fa7c4;font-size:12px}
h2{color:#f8fbff;font-size:19px;margin:28px 0 12px}
table{width:100%;border-collapse:collapse;background:#0d1c30;border:1px solid #1d3350;border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #16263d;vertical-align:top}
th{color:#9fb6d1;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
tr:last-child td{border-bottom:0}
.badge{display:inline-block;font-family:ui-monospace,Consolas,monospace;font-size:11px;padding:2px 7px;border-radius:999px;border:1px solid #2a4668;margin:2px 3px 2px 0;color:#bfe3ff}
.badge.path{background:#12253c}
.badge.net{background:#0f2b26;border-color:#1c5a4a;color:#a7f3d0}
.badge.secret{background:#2c1620;border-color:#6b2438;color:#fecdd3}
.badge.write{background:#2b2110;border-color:#6b5220;color:#fde68a}
.risk-error{color:#fca5a5}
.risk-warning{color:#fcd34d}
.risk-note{color:#93c5fd}
.server{margin-bottom:14px}
.server h3{margin:0 0 6px;color:#e8f2ff;font-size:16px}
.meta{color:#8fa7c4;font-size:12px;margin-bottom:8px}
.empty{color:#8fa7c4;font-style:italic}
code{font-family:ui-monospace,Consolas,monospace;color:#bfe3ff}
</style></head><body><div class="wrap">`)
	fmt.Fprintf(&b, "<h1>Agent capability graph</h1><p class=\"sub\">%s</p>", esc(g.Target))
	hosts := 0
	for _, s := range g.Servers {
		hosts += len(s.Endpoints)
	}
	errors, warnings := 0, 0
	for _, r := range g.Risks {
		if r.Severity == agentpreflight.SeverityError {
			errors++
		} else {
			warnings++
		}
	}
	fmt.Fprintf(&b, `<div class="grid">
<div class="card"><strong>%d</strong><span>servers</span></div>
<div class="card"><strong>%d</strong><span>network endpoints</span></div>
<div class="card"><strong>%d</strong><span>high-risk findings</span></div>
<div class="card"><strong>%d</strong><span>derived risks</span></div>
</div>`, len(g.Servers), hosts, errors, len(g.Risks))
	if len(g.Risks) > 0 {
		b.WriteString(`<h2>Blast-radius risks</h2><table><thead><tr><th>Severity</th><th>Risk</th><th>Server</th><th>Detail</th></tr></thead><tbody>`)
		for _, risk := range g.Risks {
			fmt.Fprintf(&b, `<tr><td class="risk-%s">%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>`,
				esc(string(risk.Severity)), esc(string(risk.Severity)), esc(risk.Rule), esc(risk.Server), esc(risk.Message))
		}
		b.WriteString("</tbody></table>")
	}
	b.WriteString("<h2>Capabilities</h2>")
	if len(g.Servers) == 0 {
		b.WriteString(`<p class="empty">No MCP servers found.</p>`)
	}
	for _, s := range g.Servers {
		b.WriteString(`<div class="server"><h3>` + esc(s.Name) + `</h3>`)
		fmt.Fprintf(&b, `<div class="meta">%s · %s · pinned=%t</div>`, esc(s.File), esc(s.Transport), s.Pinned)
		if s.Spec != "" {
			fmt.Fprintf(&b, `<div class="meta">launch: <code>%s</code></div>`, esc(s.Spec))
		}
		b.WriteString("<div>")
		for _, p := range s.Paths {
			class := "badge path"
			label := "read"
			if p.Writable {
				class += " write"
				label = "write"
			}
			fmt.Fprintf(&b, `<span class="%s">%s: %s</span>`, class, label, esc(p.Path))
		}
		for _, ep := range s.Endpoints {
			fmt.Fprintf(&b, `<span class="badge net">egress: %s:%d</span>`, esc(ep.Host), ep.Port)
		}
		for _, key := range s.SecretKeys {
			fmt.Fprintf(&b, `<span class="badge secret">secret: %s</span>`, esc(key))
		}
		if len(s.Paths) == 0 && len(s.Endpoints) == 0 && len(s.SecretKeys) == 0 {
			b.WriteString(`<span class="empty">No static capabilities inferred.</span>`)
		}
		b.WriteString("</div></div>")
	}
	b.WriteString("</div></body></html>\n")
	return b.String()
}
