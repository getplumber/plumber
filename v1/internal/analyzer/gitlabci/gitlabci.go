package gitlabci

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	gitlabprovider "github.com/getplumber/plumber/v1/internal/provider/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer struct{}

func (Analyzer) Name() string  { return "gitlab-ci" }
func (Analyzer) Block() string { return "gitlab" }

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	return gitlabprovider.Controls(cfg.Gitlab)
}

func (Analyzer) Applies(in analyzer.Input) bool {
	if in.Offline() {
		return analyzer.Exists(in.Files, gitlabprovider.CIConfigPath)
	}
	return in.Provider.Name() == "gitlab"
}

func (Analyzer) Run(ctx context.Context, in analyzer.Input, controls []policy.Control) ([]finding.Finding, error) {
	doc, err := gitlabprovider.Load(analyzer.Files{FS: in.Files})
	if err != nil {
		return nil, err
	}
	for _, msg := range doc.Problems() {
		in.Log.Warn().Msg(msg)
	}
	if in.Offline() {
		in.Log.Info().Msg("gitlab-ci: offline, includes, components and templates aren't read")
	}
	return policy.Eval(ctx, policy.Input{Document: doc, Controls: controls})
}
