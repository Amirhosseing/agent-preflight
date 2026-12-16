package agentpreflight

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ArtifactFinding is one secret-like value found in an AI tool artifact.
type ArtifactFinding struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
}

// ArtifactReport summarizes a local artifact scan.
type ArtifactReport struct {
	Roots         []string          `json:"roots"`
	FilesScanned  int               `json:"files_scanned"`
	Findings      []ArtifactFinding `json:"findings"`
	FindingsCount int               `json:"findings_count"`
}

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var artifactPatterns = []secretPattern{
	{"aws-access-key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github-token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{"openai-key", regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`)},
	{"stripe-key", regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{20,}\b`)},
	{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"bearer-token", regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._-]{20,}`)},
	{"credential-assignment", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}`)},
}

// DefaultArtifactRoots lists known AI tool data directories. Only existing
// directories are returned by ScanArtifacts.
func DefaultArtifactRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	rels := []string{
		".claude", ".codex", ".cursor", ".gemini", ".continue",
		".codeium/windsurf", ".kiro", ".aws/amazonq",
		".config/opencode", ".local/share/opencode",
		".config/Code/User/globalStorage/saoudrizwan.claude-dev",
		".config/Code/User/globalStorage/rooveterinaryinc.roo-cline",
	}
	roots := make([]string, 0, len(rels)+4)
	for _, rel := range rels {
		roots = append(roots, filepath.Join(home, filepath.FromSlash(rel)))
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		roots = append(roots,
			filepath.Join(appData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev"),
			filepath.Join(appData, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline"),
			filepath.Join(appData, "Claude"),
			filepath.Join(appData, "Zed"),
		)
	}
	sort.Strings(roots)
	return roots
}

var artifactSkipDirs = map[string]bool{
	"Cache": true, "CachedData": true, "Code Cache": true, "GPUCache": true,
	"DawnCache": true, "blob_storage": true, "Service Worker": true,
	"node_modules": true, ".git": true, "Crashpad": true, "logs": false,
}

// ScanArtifacts scans AI tool data directories for secret-like values. Roots
// that do not exist are skipped. The scanner never prints a full secret.
func ScanArtifacts(roots []string, maxSize int64, maxFiles int) (ArtifactReport, error) {
	if maxSize <= 0 {
		maxSize = 2 << 20
	}
	if maxFiles <= 0 {
		maxFiles = 10000
	}
	report := ArtifactReport{}
	seenRoots := map[string]bool{}
	for _, root := range roots {
		abs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		if seenRoots[abs] {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || !info.IsDir() {
			continue
		}
		seenRoots[abs] = true
		report.Roots = append(report.Roots, abs)
		scanned := 0
		err = filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != abs && artifactSkipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if scanned >= maxFiles {
				return filepath.SkipAll
			}
			info, err := d.Info()
			if err != nil || info.Size() == 0 || info.Size() > maxSize {
				return nil
			}
			scanned++
			report.FilesScanned++
			findings, err := scanArtifactFile(path)
			if err != nil {
				return nil
			}
			report.Findings = append(report.Findings, findings...)
			return nil
		})
		if err != nil {
			return report, err
		}
	}
	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].File != report.Findings[j].File {
			return report.Findings[i].File < report.Findings[j].File
		}
		return report.Findings[i].Line < report.Findings[j].Line
	})
	report.FindingsCount = len(report.Findings)
	return report, nil
}

func scanArtifactFile(path string) ([]ArtifactFinding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head := make([]byte, 8192)
	n, _ := io.ReadFull(f, head)
	if bytes.IndexByte(head[:n], 0) >= 0 {
		return nil, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var findings []ArtifactFinding
	reader := bufio.NewReaderSize(f, 64*1024)
	line := 0
	for {
		row, err := reader.ReadString('\n')
		line++
		if row != "" {
			findings = append(findings, scanArtifactLine(path, line, row)...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return findings, err
		}
	}
	return findings, nil
}

func scanArtifactLine(path string, line int, row string) []ArtifactFinding {
	if len(row) > 1<<20 {
		row = row[:1<<20]
	}
	var out []ArtifactFinding
	seen := map[string]bool{}
	for _, pattern := range artifactPatterns {
		match := pattern.re.FindString(row)
		if match == "" || seen[pattern.name] {
			continue
		}
		seen[pattern.name] = true
		out = append(out, ArtifactFinding{
			File:    path,
			Line:    line,
			Kind:    pattern.name,
			Preview: maskSecret(match),
		})
	}
	return out
}

func maskSecret(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "***"
	}
	if len(value) <= 8 {
		return "***"
	}
	return fmt.Sprintf("%s…%s", value[:4], value[len(value)-2:])
}
