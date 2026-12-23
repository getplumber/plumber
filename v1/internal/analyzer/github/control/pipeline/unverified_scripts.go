package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type unverifiedScriptsInput struct {
	Scripts    []script                  `json:"scripts"`
	Repository string                    `json:"repository"`
	Config     unverifiedScriptsSettings `json:"config"`
}

type unverifiedScriptsSettings struct {
	TrustedURLs []string `json:"trusted_urls"`
}

func UnverifiedScripts(cfg configgithub.UnverifiedScripts) check.Check {
	return check.New("unverified_scripts", "github.pipeline.unverified_scripts", cfg, func(doc *document.Document) (any, error) {
		return unverifiedScriptsInput{
			Scripts:    scripts(doc),
			Repository: doc.Repository,
			Config:     unverifiedScriptsSettings{TrustedURLs: append([]string{}, cfg.TrustedURLs...)},
		}, nil
	}).Reads(need.Workflows, need.Imports)
}
