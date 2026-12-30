package script

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type unverifiedScriptsInput struct {
	Scripts []jobScript               `json:"scripts"`
	Config  unverifiedScriptsSettings `json:"config"`
}

type unverifiedScriptsSettings struct {
	TrustedURLs []string `json:"trusted_urls"`
}

func UnverifiedScripts(cfg setting.UnverifiedScripts) check.Check {
	return check.New("unverified_scripts", "gitlab.ci.script.unverified_scripts", cfg, func(doc *document.Document) (any, error) {
		return unverifiedScriptsOf(doc, cfg), nil
	}).WithNeeds(need.WithPaths(need.Pipeline, check.Optional(need.Project), check.Optional(need.Registry))...)
}

func unverifiedScriptsOf(doc *document.Document, cfg setting.UnverifiedScripts) unverifiedScriptsInput {
	return unverifiedScriptsInput{
		Scripts: jobScripts(doc.CI),
		Config:  unverifiedScriptsSettings{TrustedURLs: append([]string{}, cfg.TrustedURLs...)},
	}
}
