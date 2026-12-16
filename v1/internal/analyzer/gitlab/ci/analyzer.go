package ci

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer struct{}

func (Analyzer) Name() string {
	return config.AnalyzerGitLabCI
}

func (Analyzer) Block() string {
	return "gitlab"
}

func (Analyzer) Paths() []string {
	return []string{"/" + ConfigPath}
}

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	return controls(cfg.Gitlab)
}

func (Analyzer) Applies(in analyzer.Input) bool {
	if in.Offline() {
		return analyzer.Exists(in.Files, ConfigPath)
	}
	return in.On(provider.GitLab)
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []policy.Control) ([]finding.Finding, error) {
	doc, err := Load(in.Files)
	if err != nil {
		return nil, err
	}
	for _, msg := range doc.Problems() {
		in.Log.Warn().Msg(msg)
	}
	if in.Offline() {
		in.Log.Info().Msgf("%s: offline, the includes and components of %s aren't read", a.Name(), ConfigPath)
	}
	return policy.Eval(ctx, policy.Input{Analyzer: a.Name(), Document: doc, Controls: controls})
}
