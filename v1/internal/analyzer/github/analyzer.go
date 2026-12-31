// Package github is the github analyzer: it reads the workflows, what they import and the settings of the repository.
package github

import (
	"context"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/attack"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config"
	configgithub "github.com/getplumber/plumber/v1/internal/config/github"
	"github.com/getplumber/plumber/v1/internal/provider"
)

type Analyzer struct {
	settings     *configgithub.Github
	capabilities []config.Capability
}

func New(settings *configgithub.Github, capabilities []config.Capability) Analyzer {
	return Analyzer{settings: settings, capabilities: capabilities}
}

func (Analyzer) Name() string {
	return catalog.AnalyzerGitHub
}

func (Analyzer) Provider() string {
	return provider.GitHub
}

func (Analyzer) Markers() []string {
	return append([]string{"/" + model.WorkflowsDir + "/"}, model.RootPaths(model.ActionFiles)...)
}

func (Analyzer) Flags() []analyzer.Flag {
	return nil
}

func (a Analyzer) Controls() []check.Control {
	return controls(a.settings, a.capabilities)
}

func (Analyzer) PathChecks(bool) []string {
	return attack.Checks()
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []check.Control) (analyzer.Result, error) {
	doc, err := Load(in.Files)
	if err != nil {
		return analyzer.Result{}, err
	}
	for _, f := range doc.Unread {
		in.Degraded.NotRead(f.Path, f.Err.Error())
	}
	controls, err = analyzer.ReadNeeds(ctx, in, a.Name(), controls, needs(ctx, in, doc, controls, a.settings), reason)
	if err != nil {
		return analyzer.Result{}, err
	}
	doc.Environment, doc.Degraded, doc.Repository = in.Environment, in.Degraded, repository(in)
	return Judge(ctx, in, doc, controls)
}

func Judge(ctx context.Context, in analyzer.Input, doc *document.Document, controls []check.Control) (analyzer.Result, error) {
	findings, err := analyzer.Evaluate(ctx, in, doc, controls)
	if err != nil {
		return analyzer.Result{}, err
	}
	chains := doc.Chains()
	for i, f := range findings {
		if chain, ok := chains[f.File]; ok {
			findings[i].Message += " Imported through `" + strings.Join(chain, "` > `") + "`."
		}
	}
	return analyzer.Result{Findings: findings, Paths: attack.Finder(doc)}, nil
}

func repository(in analyzer.Input) string {
	if !in.Offline() {
		return in.Provider.String()
	}
	_, host, _ := strings.Cut(in.Environment["GITHUB_SERVER_URL"], "://")
	return host + "/" + in.Environment[document.RepositoryVariable]
}
