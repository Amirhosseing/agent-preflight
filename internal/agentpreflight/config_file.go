package agentpreflight

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileConfig is the optional repository configuration loaded from
// .agent-preflight.yaml. Flags override these values.
type FileConfig struct {
	FailOn      string   `yaml:"fail-on"`
	Format      string   `yaml:"format"`
	Exclude     []string `yaml:"exclude"`
	Baseline    string   `yaml:"baseline"`
	ChangedOnly bool     `yaml:"changed-only"`
	Since       string   `yaml:"since"`
	Profile     string   `yaml:"profile"`
	Home        bool     `yaml:"home"`
	AllowEmpty  bool     `yaml:"allow-empty"`
	WarnDays    int      `yaml:"warn-days"`

	// Dir is the directory containing the config file. Relative paths in the
	// config (such as baseline) resolve against it.
	Dir string `yaml:"-"`
}

// Options converts config values to discovery options.
func (c FileConfig) Options() Options {
	return Options{
		IncludeHome: c.Home,
		Exclude:     append([]string(nil), c.Exclude...),
		ChangedOnly: c.ChangedOnly,
		Since:       c.Since,
	}
}

// FindConfig searches for .agent-preflight.yaml next to target and in parent
// directories.
func FindConfig(target string) string {
	if target == "" {
		target = "."
	}
	dir := target
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		dir = filepath.Dir(target)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	for {
		for _, name := range []string{".agent-preflight.yaml", ".agent-preflight.yml"} {
			candidate := filepath.Join(abs, name)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return ""
		}
		abs = parent
	}
}

// LoadConfig parses a config file.
func LoadConfig(path string) (FileConfig, error) {
	var cfg FileConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Profile != "" {
		if _, err := ProfileFailOn(cfg.Profile); err != nil {
			return cfg, fmt.Errorf("config %s: %w", path, err)
		}
	}
	for i := range cfg.Exclude {
		cfg.Exclude[i] = strings.TrimSpace(cfg.Exclude[i])
	}
	cfg.Dir = filepath.Dir(path)
	return cfg, nil
}

// ProfileFailOn maps a profile name to the default -fail-on threshold.
func ProfileFailOn(profile string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "":
		return "", nil
	case "baseline":
		return "error", nil
	case "hardened":
		return "warning", nil
	case "strict":
		return "note", nil
	default:
		return "", fmt.Errorf("invalid profile %q: use baseline, hardened or strict", profile)
	}
}
