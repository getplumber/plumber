package run

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type unverifiedScriptsInput struct {
	Scripts    []document.Script         `json:"scripts"`
	Repository string                    `json:"repository"`
	Config     unverifiedScriptsSettings `json:"config"`
}

type unverifiedScriptsSettings struct {
	TrustedURLs []string `json:"trusted_urls"`
}

func UnverifiedScripts(cfg configworkflow.UnverifiedScripts) check.Check {
	return check.New("unverified_scripts", "github.workflow.run.unverified_scripts", cfg, func(doc *document.Document) (any, error) {
		return unverifiedScriptsInput{
			Scripts:    doc.Scripts(),
			Repository: doc.Repository,
			Config:     unverifiedScriptsSettings{TrustedURLs: append([]string{}, cfg.TrustedURLs...)},
		}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}
