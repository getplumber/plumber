package githubactions

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	githubprovider "github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer struct{}

func (Analyzer) Name() string    { return "github-actions" }
func (Analyzer) Block() string   { return "github" }
func (Analyzer) Paths() []string { return []string{"/" + githubprovider.WorkflowsDir + "/*"} }

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	return githubprovider.Controls(cfg.Github)
}

func (Analyzer) Applies(in analyzer.Input) bool {
	if in.Offline() {
		return analyzer.Exists(in.Files, githubprovider.WorkflowsDir)
	}
	return in.Provider.Name() == "github"
}

func (Analyzer) Run(ctx context.Context, in analyzer.Input, controls []policy.Control) ([]finding.Finding, error) {
	doc, err := githubprovider.Load(analyzer.Files{FS: in.Files})
	if err != nil {
		return nil, err
	}
	for _, msg := range doc.Problems() {
		in.Log.Warn().Msg(msg)
	}
	if in.Offline() {
		in.Log.Info().Msg("github-actions: offline, imported actions and reusable workflows aren't read")
	}
	return policy.Eval(ctx, policy.Input{Document: doc, Controls: controls})
}
