package config

import (
	"slices"
	"sync"

	"github.com/getplumber/plumber/v1/pkg/config/control"
	"github.com/getplumber/plumber/v1/pkg/config/github"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config/mise"
)

const (
	catalogVersion = 2
	docsURL        = "https://getplumber.io/docs/cli/issues/"

	AnalyzerGitHubActions = "github-actions"
	AnalyzerGitLabCI      = "gitlab-ci"
	AnalyzerMise          = "mise"
)

type Catalog struct {
	Version    int               `json:"catalogVersion"`
	CLIVersion string            `json:"cliVersion"`
	Controls   []control.Control `json:"controls"`
}

func NewCatalog(cliVersion string) Catalog {
	c := Catalog{Version: catalogVersion, CLIVersion: cliVersion}
	c.add(AnalyzerGitHubActions, github.Controls()...)
	c.add(AnalyzerGitLabCI, gitlab.Controls()...)
	c.add(AnalyzerMise, mise.Control())
	return c
}

func (c *Catalog) add(analyzer string, topics ...control.Control) {
	for _, topic := range topics {
		t := slices.IndexFunc(c.Controls, func(known control.Control) bool { return known.Name == topic.Name })
		if t < 0 {
			t = len(c.Controls)
			c.Controls = append(c.Controls, control.Control{Name: topic.Name, Description: topic.Description})
		}
		merged := &c.Controls[t]
		for _, issue := range topic.Issues {
			i := slices.IndexFunc(merged.Issues, func(known control.Issue) bool { return known.Code == issue.Code })
			if i < 0 {
				i = len(merged.Issues)
				issue.DocURL = docsURL + issue.Code
				merged.Issues = append(merged.Issues, issue)
			}
			merged.Issues[i].Analyzers = append(merged.Issues[i].Analyzers, analyzer)
		}
	}
}

var issuesByCode = sync.OnceValue(func() map[string]control.Issue {
	issues := map[string]control.Issue{}
	for _, topic := range NewCatalog("").Controls {
		for _, issue := range topic.Issues {
			issues[issue.Code] = issue
		}
	}
	return issues
})

func LookupIssue(code string) (control.Issue, bool) {
	issue, ok := issuesByCode()[code]
	issue.Analyzers = slices.Clone(issue.Analyzers)
	return issue, ok
}
