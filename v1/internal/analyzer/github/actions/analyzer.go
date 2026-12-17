package actions

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type Analyzer struct {
	settings *configgithub.Github
}

func New(settings *configgithub.Github) Analyzer {
	return Analyzer{settings: settings}
}

func (Analyzer) Name() string {
	return config.AnalyzerGitHubActions
}

func (Analyzer) Block() string {
	return "github"
}

func (Analyzer) Provider() string {
	return provider.GitHub
}

func (Analyzer) Markers() []string {
	return []string{"/" + WorkflowsDir + "/"}
}

func (Analyzer) Paths() []string {
	return []string{"/" + WorkflowsDir + "/*"}
}

func (Analyzer) Flags() []analyzer.Flag {
	return nil
}

func (a Analyzer) Controls() []policy.Control {
	return controls(a.settings)
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []policy.Control) ([]finding.Finding, error) {
	doc, err := Load(in.Files)
	if err != nil {
		return nil, err
	}
	found, err := analyzer.Evaluate(ctx, in, a.Name(), doc, controls)
	if in.Offline() {
		in.Log.Info().Msgf("%s: offline, imported actions and reusable workflows aren't read", a.Name())
	}
	return found, err
}
