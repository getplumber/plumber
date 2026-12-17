package mise

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type Analyzer struct {
	settings *configmise.Mise
}

func New(settings *configmise.Mise) Analyzer {
	return Analyzer{settings: settings}
}

func (Analyzer) Name() string {
	return config.AnalyzerMise
}

func (Analyzer) Block() string {
	return "mise"
}

func (Analyzer) Provider() string {
	return ""
}

func (a Analyzer) Markers() []string {
	return a.Paths()
}

func (Analyzer) Paths() []string {
	return []string{
		"mise.toml", ".mise.toml", "mise.*.toml", ".mise.*.toml",
		"mise.lock", ".mise.lock", "mise.*.lock", ".mise.*.lock", ".tool-versions",
		"/.config/mise.toml", "/.config/mise/", "/mise/", "/.mise/", "/mise-tasks/", "/.mise-tasks/",
	}
}

func (Analyzer) Flags() []analyzer.Flag {
	return nil
}

func (a Analyzer) Controls() []policy.Control {
	return []policy.Control{policy.NewControl("mise", a.settings)}
}

func (Analyzer) Run(context.Context, analyzer.Input, []policy.Control) ([]finding.Finding, error) {
	return []finding.Finding{}, nil
}
