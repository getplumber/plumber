package actions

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
	return config.AnalyzerGitHubActions
}

func (Analyzer) Block() string {
	return "github"
}

func (Analyzer) Paths() []string {
	return []string{"/" + WorkflowsDir + "/*"}
}

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	return controls(cfg.Github)
}

func (Analyzer) Applies(in analyzer.Input) bool {
	if in.Offline() {
		return analyzer.Exists(in.Files, WorkflowsDir)
	}
	return in.On(provider.GitHub)
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []policy.Control) ([]finding.Finding, error) {
	doc, err := Load(in.Files)
	if err != nil {
		return nil, err
	}
	return analyzer.Evaluate(ctx, in, a.Name(), doc, "imported actions and reusable workflows aren't read", controls)
}
