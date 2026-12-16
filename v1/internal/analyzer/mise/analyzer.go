package mise

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config"
)

var configFiles = []string{
	"mise.toml", ".mise.toml", "mise.lock", ".mise.lock",
	".config/mise.toml", ".config/mise/config.toml", "mise/config.toml", ".mise/config.toml",
}

type Analyzer struct{}

func (Analyzer) Name() string {
	return config.AnalyzerMise
}

func (Analyzer) Block() string {
	return "mise"
}

func (Analyzer) Paths() []string {
	return []string{
		"mise.toml", ".mise.toml", "mise.*.toml", ".mise.*.toml",
		"mise.lock", ".mise.lock", "mise.*.lock", ".mise.*.lock", ".tool-versions",
		"/.config/mise.toml", "/.config/mise/", "/mise/", "/.mise/", "/mise-tasks/", "/.mise-tasks/",
	}
}

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	return []policy.Control{policy.NewControl("mise", cfg.Mise)}
}

func (Analyzer) Applies(in analyzer.Input) bool {
	if in.Offline() {
		return analyzer.Exists(in.Files, configFiles...)
	}
	return true
}

func (Analyzer) Run(context.Context, analyzer.Input, []policy.Control) ([]finding.Finding, error) {
	return []finding.Finding{}, nil
}
