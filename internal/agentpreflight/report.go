package agentpreflight

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

// WriteText writes the human-readable report.
func WriteText(w io.Writer, r Report) error {
	if _, err := fmt.Fprintf(w, "agent-preflight: %s\n", r.Target); err != nil {
		return err
	}
	for _, f := range r.Findings {
		loc := ""
		if f.File != "" {
			loc = filepath.Base(f.File)
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Line)
			}
			if f.Server != "" {
				loc += " " + f.Server
			}
			loc = " (" + loc + ")"
		}
		if _, err := fmt.Fprintf(w, "%-7s %s%s\n        %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, loc, f.Message); err != nil {
			return err
		}
		if f.Suggestion != "" {
			if _, err := fmt.Fprintf(w, "        fix: %s\n", f.Suggestion); err != nil {
				return err
			}
		}
	}
	if len(r.Findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	s := r.Summarize()
	_, err := fmt.Fprintf(w, "%d finding(s): %d error(s), %d warning(s), %d note(s)\n", len(r.Findings), s.Errors, s.Warnings, s.Notes)
	return err
}

type jsonReport struct {
	Target   string    `json:"target"`
	Files    []string  `json:"files"`
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
}

// WriteJSON writes the machine-readable report.
func WriteJSON(w io.Writer, r Report) error {
	payload := jsonReport{Target: r.Target, Files: r.Files, Summary: r.Summarize(), Findings: r.Findings}
	if payload.Files == nil {
		payload.Files = []string{}
	}
	if payload.Findings == nil {
		payload.Findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

// WriteMarkdown writes a GitHub-flavored summary.
func WriteMarkdown(w io.Writer, r Report) error {
	s := r.Summarize()
	if _, err := fmt.Fprintf(w, "## Agent Preflight: `%s`\n\n", r.Target); err != nil {
		return err
	}
	if len(r.Findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	if _, err := fmt.Fprintf(w, "**%d finding(s):** %d error(s), %d warning(s), %d note(s)\n\n| Severity | Rule | Location | Message | Fix |\n| --- | --- | --- | --- | --- |\n",
		len(r.Findings), s.Errors, s.Warnings, s.Notes); err != nil {
		return err
	}
	for _, f := range r.Findings {
		loc := f.File
		if loc != "" && f.Line > 0 {
			loc += fmt.Sprintf(":%d", f.Line)
		}
		if f.Server != "" {
			loc += " " + f.Server
		}
		if _, err := fmt.Fprintf(w, "| %s | `%s` | %s | %s | %s |\n",
			f.Severity, mdCell(f.RuleID), mdCell(loc), mdCell(f.Message), mdCell(f.Suggestion)); err != nil {
			return err
		}
	}
	return nil
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

type codeClimateIssue struct {
	Description string              `json:"description"`
	CheckName   string              `json:"check_name"`
	Fingerprint string              `json:"fingerprint"`
	Severity    string              `json:"severity"`
	Location    codeClimateLocation `json:"location"`
}

type codeClimateLocation struct {
	Path  string           `json:"path"`
	Lines codeClimateLines `json:"lines"`
}

type codeClimateLines struct {
	Begin int `json:"begin"`
}

// WriteCodeClimate writes a GitLab Code Quality / Code Climate report.
func WriteCodeClimate(w io.Writer, r Report) error {
	issues := make([]codeClimateIssue, 0, len(r.Findings))
	for _, f := range r.Findings {
		path := filepath.ToSlash(f.File)
		if path == "" {
			path = "(settings)"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		desc := f.Message
		if f.Suggestion != "" {
			desc += " Fix: " + f.Suggestion
		}
		issues = append(issues, codeClimateIssue{
			Description: desc,
			CheckName:   f.RuleID,
			Fingerprint: fingerprint(f),
			Severity:    codeClimateSeverity(f.Severity),
			Location:    codeClimateLocation{Path: path, Lines: codeClimateLines{Begin: line}},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(issues)
}

func codeClimateSeverity(s Severity) string {
	switch s {
	case SeverityError:
		return "critical"
	case SeverityWarning:
		return "major"
	case SeverityNote:
		return "minor"
	default:
		return "major"
	}
}

// WriteCSV writes a findings table.
func WriteCSV(w io.Writer, r Report) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"severity", "rule_id", "title", "file", "line", "server", "message", "suggestion"}); err != nil {
		return err
	}
	for _, f := range r.Findings {
		line := ""
		if f.Line > 0 {
			line = strconv.Itoa(f.Line)
		}
		if err := cw.Write([]string{string(f.Severity), f.RuleID, f.Title, filepath.ToSlash(f.File), line, f.Server, f.Message, f.Suggestion}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteHTML writes a standalone HTML report.
func WriteHTML(w io.Writer, r Report) error {
	s := r.Summarize()
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Agent Preflight report</title>")
	b.WriteString("<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#0f172a;background:#f8fafc}h1{font-size:1.35rem}table{border-collapse:collapse;width:100%;background:#fff}th,td{border:1px solid #cbd5e1;padding:.5rem;text-align:left;vertical-align:top;font-size:.88rem}th{background:#e2e8f0}code{font-family:ui-monospace,monospace;font-size:.84rem}.error{color:#b91c1c}.warning{color:#b45309}.note{color:#1d4ed8}</style></head><body>\n")
	fmt.Fprintf(&b, "<h1>Agent Preflight: <code>%s</code></h1>\n", html.EscapeString(r.Target))
	if len(r.Findings) == 0 {
		b.WriteString("<p>No findings.</p>\n")
	} else {
		fmt.Fprintf(&b, "<p><strong>%d finding(s):</strong> %d error(s), %d warning(s), %d note(s)</p>\n", len(r.Findings), s.Errors, s.Warnings, s.Notes)
		b.WriteString("<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th><th>Fix</th></tr></thead><tbody>\n")
		for _, f := range r.Findings {
			loc := filepath.ToSlash(f.File)
			if loc != "" && f.Line > 0 {
				loc += fmt.Sprintf(":%d", f.Line)
			}
			if f.Server != "" {
				loc += " " + f.Server
			}
			fmt.Fprintf(&b, "<tr><td class=\"%s\">%s</td><td><code>%s</code><br>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(string(f.Severity)), html.EscapeString(string(f.Severity)),
				html.EscapeString(f.RuleID), html.EscapeString(f.Title), html.EscapeString(loc),
				html.EscapeString(f.Message), html.EscapeString(f.Suggestion))
		}
		b.WriteString("</tbody></table>\n")
	}
	b.WriteString("</body></html>\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func fingerprint(f Finding) string {
	h := sha256.New()
	for _, part := range []string{f.RuleID, filepath.ToSlash(f.File), f.Server, f.Message} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// WriteGitHubAnnotations emits findings as GitHub Actions workflow commands.
func WriteGitHubAnnotations(w io.Writer, r Report) error {
	for _, f := range r.Findings {
		command := "notice"
		switch f.Severity {
		case SeverityError:
			command = "error"
		case SeverityWarning:
			command = "warning"
		}
		props := make([]string, 0, 3)
		if f.File != "" {
			props = append(props, "file="+workflowEscapeProperty(f.File))
		}
		if f.Line > 0 {
			props = append(props, fmt.Sprintf("line=%d", f.Line))
		}
		if f.RuleID != "" {
			props = append(props, "title="+workflowEscapeProperty("agent-preflight "+f.RuleID))
		}
		msg := f.Message
		if f.Suggestion != "" {
			msg += "\nFix: " + f.Suggestion
		}
		line := "::" + command
		if len(props) > 0 {
			line += " " + strings.Join(props, ",")
		}
		line += "::" + workflowEscapeData(msg) + "\n"
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
	}
	return nil
}

func workflowEscapeData(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

func workflowEscapeProperty(s string) string {
	s = workflowEscapeData(s)
	s = strings.ReplaceAll(s, ":", "%3A")
	s = strings.ReplaceAll(s, ",", "%2C")
	return s
}
