package script

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type unverifiedScriptsInput struct {
	Scripts []jobScript               `json:"scripts"`
	Config  unverifiedScriptsSettings `json:"config"`
}

type unverifiedScriptsSettings struct {
	TrustedURLs []string `json:"trusted_urls"`
}

func UnverifiedScripts(cfg configci.UnverifiedScripts) check.Check {
	return check.New("unverified_scripts", "gitlab.ci.script.unverified_scripts", cfg, func(doc *document.Document) (any, error) {
		return unverifiedScriptsOf(doc, cfg), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.SettingsVariables), check.Optional(need.Project))
}

func unverifiedScriptsOf(doc *document.Document, cfg configci.UnverifiedScripts) unverifiedScriptsInput {
	return unverifiedScriptsInput{
		Scripts: jobScripts(doc.CI),
		Config:  unverifiedScriptsSettings{TrustedURLs: append([]string{}, cfg.TrustedURLs...)},
	}
}
