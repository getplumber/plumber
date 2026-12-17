package registry

import (
	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/actions"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise"
	"github.com/getplumber/plumber/v1/pkg/config"
)

func Build(cfg *config.Config) []analyzer.Analyzer {
	return []analyzer.Analyzer{
		actions.New(cfg.Github),
		ci.New(cfg.Gitlab),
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
