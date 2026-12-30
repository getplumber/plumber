package config

import (
	"sync"

	"github.com/getplumber/plumber/v1/internal/config/control"
	"github.com/getplumber/plumber/v1/internal/config/github"
	"github.com/getplumber/plumber/v1/internal/config/gitlab"
	"github.com/getplumber/plumber/v1/internal/config/mise"
)

const (
	catalogVersion = 2
	docsURL        = "https://getplumber.io/docs/cli/issues/"

	AnalyzerGitHub = "github"
	AnalyzerGitLab = "gitlab"
	AnalyzerMise   = "mise"
)

type Catalog struct {
	Version    int               `json:"catalogVersion"`
	CLIVersion string            `json:"cliVersion"`
	Controls   []control.Control `json:"controls"`
}

func NewCatalog(cliVersion string) Catalog {
	c := Catalog{Version: catalogVersion, CLIVersion: cliVersion}
	c.add(AnalyzerGitHub, github.Controls()...)
	c.add(AnalyzerGitLab, gitlab.Controls()...)
	c.add(AnalyzerMise, mise.Controls()...)
	return c
}

func (c *Catalog) add(analyzer string, controls ...control.Control) {
	for _, ctl := range controls {
		ctl.Analyzer = analyzer
		for i := range ctl.Issues {
			ctl.Issues[i].DocURL = docsURL + ctl.Issues[i].Code
		}
		c.Controls = append(c.Controls, ctl)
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
	return issue, ok
}
