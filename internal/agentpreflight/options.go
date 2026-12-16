package agentpreflight

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options controls discovery for a run.
type Options struct {
	IncludeHome bool
	Exclude     []string
	ChangedOnly bool
	Since       string
}

// DiscoverOptions is Discover with filtering for excluded paths and
// changed-only scans.
func DiscoverOptions(target string, opts Options) ([]string, error) {
	if target == "" {
		target = "."
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", target, err)
	}
	root := target
	if !info.IsDir() {
		root = filepath.Dir(target)
	}
	allow, err := pathFilter(root, opts)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var files []string
	add := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if seen[abs] || !allow(p) {
			return
		}
		seen[abs] = true
		files = append(files, p)
	}
	if !info.IsDir() {
		if _, _, ok := classifyPath(target); ok {
			add(target)
		} else if sniffMCPFile(target) {
			add(target)
		} else {
			return nil, fmt.Errorf("%s is not a recognized agent or MCP configuration file", target)
		}
	} else {
		err := filepath.WalkDir(target, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != target && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if _, _, ok := classifyPath(p); ok {
				add(p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if opts.IncludeHome && !opts.ChangedOnly {
		for _, p := range HomeConfigFiles() {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				add(p)
			}
		}
	}
	sortStrings(files)
	return files, nil
}

// HomeConfigFiles returns known user-level config candidates, whether or not
// they exist. It is used by discovery and by the doctor command.
func HomeConfigFiles() []string {
	return homeConfigFiles()
}

func pathFilter(root string, opts Options) (func(string) bool, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		rootAbs = root
	}
	var changed map[string]bool
	if opts.ChangedOnly {
		changed, err = changedFiles(rootAbs, opts.Since)
		if err != nil {
			return nil, err
		}
	}
	return func(p string) bool {
		if matchesExclude(p, rootAbs, opts.Exclude) {
			return false
		}
		if changed == nil {
			return true
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		rel, err := filepath.Rel(rootAbs, abs)
		if err != nil {
			return false
		}
		return changed[filepath.ToSlash(rel)]
	}, nil
}

func matchesExclude(file, root string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	rel, err := filepath.Rel(root, file)
	if err != nil {
		rel = file
	}
	targets := []string{filepath.ToSlash(file), filepath.ToSlash(rel), filepath.Base(file)}
	for _, raw := range patterns {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			continue
		}
		for _, target := range targets {
			if globMatch(pattern, target) {
				return true
			}
		}
	}
	return false
}

// globMatch supports *, ? and ** (matching across path separators).
func globMatch(pattern, target string) bool {
	if pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "**") {
		ok, err := path.Match(pattern, target)
		return err == nil && ok
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				if i+2 < len(pattern) && pattern[i+2] == '/' {
					b.WriteString("(?:.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(filepath.ToSlash(target))
}

// changedFiles returns slash-relative paths (from root) reported by git for the
// working tree, the index and commits since the given ref.
func changedFiles(root, since string) (map[string]bool, error) {
	top, err := gitOutput(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("changed-only requires a git repository: %w", err)
	}
	top = strings.TrimSpace(top)
	if top == "" {
		top = root
	}
	prefix, err := gitOutput(root, "rev-parse", "--show-prefix")
	if err != nil {
		return nil, fmt.Errorf("changed-only prefix: %w", err)
	}
	prefix = filepath.ToSlash(strings.TrimSpace(prefix))
	seen := map[string]bool{}
	add := func(out string) {
		for _, line := range strings.Split(out, "\n") {
			line = filepath.ToSlash(strings.TrimSpace(line))
			if line == "" {
				continue
			}
			if prefix != "" {
				if !strings.HasPrefix(line, prefix) {
					continue
				}
				line = strings.TrimPrefix(line, prefix)
			}
			seen[line] = true
		}
	}
	var outputs []string
	if since != "" {
		out, err := gitOutput(top, "diff", "--name-only", since+"...HEAD")
		if err != nil {
			return nil, fmt.Errorf("changed-only diff %s...HEAD: %w", since, err)
		}
		outputs = append(outputs, out)
	}
	for _, args := range [][]string{
		{"diff", "--name-only", "HEAD"},
		{"diff", "--name-only", "--cached"},
		{"ls-files", "--others", "--exclude-standard"},
	} {
		out, err := gitOutput(top, args...)
		if err != nil {
			return nil, fmt.Errorf("changed-only %s: %w", strings.Join(args, " "), err)
		}
		outputs = append(outputs, out)
	}
	for _, out := range outputs {
		add(out)
	}
	return seen, nil
}

func gitOutput(dir string, args ...string) (string, error) {
	full := append([]string{"-C", dir}, args...)
	out, err := exec.Command("git", full...).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func sortStrings(values []string) {
	sort.Strings(values)
}
