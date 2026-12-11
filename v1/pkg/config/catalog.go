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

	providerGitHub = "github"
	providerGitLab = "gitlab"
)

type Catalog struct {
	Version    int               `json:"catalogVersion"`
	CLIVersion string            `json:"cliVersion"`
	Controls   []control.Control `json:"controls"`
}

func NewCatalog(cliVersion string) Catalog {
	c := Catalog{Version: catalogVersion, CLIVersion: cliVersion}
	c.add(providerGitLab, gitlab.Controls()...)
	c.add(providerGitHub, github.Controls()...)
	c.add(providerGitLab, mise.Control())
	c.add(providerGitHub, mise.Control())
	for _, topic := range c.Controls {
		for _, check := range topic.Checks {
			slices.Sort(check.Providers)
			for i := range check.Issues {
				check.Issues[i].DocURL = docsURL + check.Issues[i].Code
			}
		}
	}
	return c
}

func (c *Catalog) add(provider string, topics ...control.Control) {
	for _, topic := range topics {
		t := slices.IndexFunc(c.Controls, func(known control.Control) bool { return known.Name == topic.Name })
		if t < 0 {
			t = len(c.Controls)
			c.Controls = append(c.Controls, control.Control{ID: topic.ID, Name: topic.Name, Description: topic.Description})
		}
		merged := &c.Controls[t]
		for _, check := range topic.Checks {
			i := slices.IndexFunc(merged.Checks, func(known control.Check) bool { return known.Name == check.Name })
			if i < 0 {
				i = len(merged.Checks)
				merged.Checks = append(merged.Checks, check)
			}
			merged.Checks[i].Providers = append(merged.Checks[i].Providers, provider)
		}
	}
}

var issuesByCode = sync.OnceValue(func() map[string]control.Issue {
	issues := map[string]control.Issue{}
	for _, topic := range NewCatalog("").Controls {
		for _, check := range topic.Checks {
			for _, issue := range check.Issues {
				issues[issue.Code] = issue
			}
		}
	}
	return issues
})

func LookupIssue(code string) (control.Issue, bool) {
	issue, ok := issuesByCode()[code]
	return issue, ok
}
