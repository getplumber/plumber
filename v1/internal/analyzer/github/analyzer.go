package github

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/finding"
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
	return config.AnalyzerGitHub
}

func (Analyzer) Provider() string {
	return provider.GitHub
}

func (Analyzer) Markers() []string {
	return []string{"/" + model.WorkflowsDir + "/"}
}

func (Analyzer) Flags() []analyzer.Flag {
	return nil
}

func (a Analyzer) Controls() []check.Control {
	return controls(a.settings)
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []check.Control) ([]finding.Finding, error) {
	doc, err := Load(in.Files)
	if err != nil {
		return nil, err
	}
	if in.Offline() {
		in.Log.Info().Msgf("%s: offline, imported actions and reusable workflows aren't read", a.Name())
	}
	doc.Environment = in.Environment
	return analyzer.Evaluate(ctx, in, doc, controls)
}
