// Package agentpreflight implements an offline, read-only configuration
// preflight for AI coding agents and MCP servers.
package agentpreflight

import (
	"fmt"
	"sort"
	"strings"
)

// Severity is the level of a finding. SARIF maps it to error, warning or note.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// ParseSeverity parses the -fail-on value.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "error":
		return SeverityError, nil
	case "warning":
		return SeverityWarning, nil
	case "note":
		return SeverityNote, nil
	case "none":
		return "", nil
	default:
		return "", fmt.Errorf("invalid severity %q: use error, warning, note or none", raw)
	}
}

// Finding is one failed check.
type Finding struct {
	RuleID     string   `json:"rule_id"`
	Title      string   `json:"title"`
	Severity   Severity `json:"severity"`
	Message    string   `json:"message"`
	Suggestion string   `json:"suggestion,omitempty"`
	File       string   `json:"file,omitempty"`
	Line       int      `json:"line,omitempty"`
	Server     string   `json:"server,omitempty"`
}

// Rule describes a check for the report and SARIF output.
type Rule struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	Description     string   `json:"description"`
	DefaultSeverity Severity `json:"default_severity"`
	Reference       string   `json:"reference,omitempty"`
}

// Report is the result of one preflight run.
type Report struct {
	Target   string    `json:"target"`
	Files    []string  `json:"files"`
	Findings []Finding `json:"findings"`
}

// Summary counts findings by severity.
type Summary struct {
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Notes    int `json:"notes"`
}

// Summarize counts the report's findings.
func (r Report) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityError:
			s.Errors++
		case SeverityWarning:
			s.Warnings++
		case SeverityNote:
			s.Notes++
		}
	}
	return s
}

// AtLeast reports whether the report has a finding at or above threshold.
// threshold == "" means no threshold (never fail).
func (r Report) AtLeast(threshold Severity) bool {
	if threshold == "" {
		return false
	}
	rank := map[Severity]int{SeverityNote: 1, SeverityWarning: 2, SeverityError: 3}
	want := rank[threshold]
	for _, f := range r.Findings {
		if rank[f.Severity] >= want {
			return true
		}
	}
	return false
}

// SortFindings orders findings deterministically.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			if a.Line == 0 {
				return false
			}
			if b.Line == 0 {
				return true
			}
			return a.Line < b.Line
		}
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		return a.RuleID < b.RuleID
	})
}

// MCPServer is one parsed MCP server definition.
type MCPServer struct {
	Name   string
	Raw    map[string]any
	File   string
	Line   int
	Format string // "json" or "toml"
}

// ParsedConfig is the normalized content of one discovered config file.
type ParsedConfig struct {
	Path    string
	Raw     []byte
	Format  string // "json" or "toml"
	Root    map[string]any
	Servers []MCPServer
	IsMCP   bool
	IsAgent bool
}
