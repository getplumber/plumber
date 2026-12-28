package mise

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type versionsInput struct {
	Configs []versionsConfig `json:"configs"`
	Config  versionsSettings `json:"config"`
}

type versionsConfig struct {
	Path  string          `json:"path"`
	Tools []requestedTool `json:"tools"`
}

type requestedTool struct {
	Name     string `json:"name"`
	Request  string `json:"request"`
	Unquoted bool   `json:"unquoted"`
	Line     int    `json:"line"`
}

type versionsSettings struct {
	ForbiddenVersions []string `json:"forbidden_versions"`
	ExemptPackages    []string `json:"exempt_packages"`
	ExemptPaths       []string `json:"exempt_paths"`
}

func requested(t model.Tool) requestedTool {
	return requestedTool{Name: t.Name, Request: t.Request(), Unquoted: t.Plumber.Unquoted, Line: t.Plumber.Line}
}

func Versions(cfg *configmise.Mise) check.Check {
	return check.New("versions", "mise.mise.versions", cfg.Versions, func(doc *document.Document) (any, error) {
		input := versionsInput{Configs: []versionsConfig{}, Config: versionsSettings{
			ForbiddenVersions: list(cfg.Versions.ForbiddenVersions),
			ExemptPackages:    list(cfg.ExemptPackages),
			ExemptPaths:       list(cfg.ExemptPaths),
		}}
		for _, c := range doc.Configs {
			out := versionsConfig{Path: c.Plumber.Path, Tools: []requestedTool{}}
			for _, t := range c.Tools {
				out.Tools = append(out.Tools, requested(t))
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).Reads(need.Configs)
}
