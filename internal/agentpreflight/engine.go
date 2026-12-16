package agentpreflight

// Run discovers agent/MCP configuration files under path, parses them and
// returns all findings. When includeHome is set, known user-level configs are
// included in addition to the repository path.
func Run(path string, includeHome bool) (Report, error) {
	files, err := Discover(path, includeHome)
	if err != nil {
		return Report{}, err
	}
	report := Report{Target: path, Files: files, Findings: []Finding{}}
	for _, file := range files {
		cfg, err := Load(file)
		if err != nil {
			return Report{}, err
		}
		if cfg.IsMCP {
			for _, server := range cfg.Servers {
				report.Findings = append(report.Findings, checkMCP(cfg, server)...)
			}
		}
		if cfg.IsAgent {
			report.Findings = append(report.Findings, checkAgent(cfg)...)
		}
	}
	SortFindings(report.Findings)
	return report, nil
}
