// Package registry builds every analyzer from the configuration.
package registry

import (
	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise"
	"github.com/getplumber/plumber/v1/internal/config"
)

func Build(cfg *config.Config) []analyzer.Analyzer {
	return []analyzer.Analyzer{
		github.New(cfg.Github, cfg.Capabilities),
		gitlab.New(cfg.Gitlab, cfg.Capabilities),
		mise.New(cfg.Mise),
	}
}

func Flags() []analyzer.Flag {
	var flags []analyzer.Flag
	for _, a := range Build(config.Default()) {
		flags = append(flags, a.Flags()...)
	}
	return flags
}
