// Package builtin lists the controls of every analyzer and finds an issue by its code.
package builtin

import (
	"sync"

	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/catalog/github"
	"github.com/getplumber/plumber/v1/internal/catalog/gitlab"
	"github.com/getplumber/plumber/v1/internal/catalog/mise"
)

const (
	catalogVersion = 2
	docsURL        = "https://getplumber.io/docs/cli/issues/"
)

type Catalog struct {
	Version    int               `json:"catalogVersion"`
	CLIVersion string            `json:"cliVersion"`
	Controls   []catalog.Control `json:"controls"`
}

func New(cliVersion string) Catalog {
	c := Catalog{Version: catalogVersion, CLIVersion: cliVersion}
	c.add(catalog.AnalyzerGitHub, github.Controls()...)
	c.add(catalog.AnalyzerGitLab, gitlab.Controls()...)
	c.add(catalog.AnalyzerMise, mise.Controls()...)
	return c
}

func (c *Catalog) add(analyzer string, controls ...catalog.Control) {
	for _, ctl := range controls {
		ctl.Analyzer = analyzer
		for i := range ctl.Issues {
			ctl.Issues[i].DocURL = docsURL + ctl.Issues[i].Code
		}
		c.Controls = append(c.Controls, ctl)
	}
}

var issuesByCode = sync.OnceValue(func() map[string]catalog.Issue {
	issues := map[string]catalog.Issue{}
	for _, topic := range New("").Controls {
		for _, issue := range topic.Issues {
			issues[issue.Code] = issue
		}
	}
	return issues
})

func LookupIssue(code string) (catalog.Issue, bool) {
	issue, ok := issuesByCode()[code]
	return issue, ok
}
