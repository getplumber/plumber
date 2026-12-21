package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type unsafeExpansionInput struct {
	Scripts []jobScript             `json:"scripts"`
	Config  unsafeExpansionSettings `json:"config"`
}

type unsafeExpansionSettings struct {
	DangerousVariables []string `json:"dangerous_variables"`
	AllowedPatterns    []string `json:"allowed_patterns"`
}

func UnsafeVariableExpansion(cfg configgitlab.UnsafeVariableExpansion) check.Check {
	return check.New("unsafe_variable_expansion", "gitlab.pipeline.unsafe_variable_expansion", cfg, func(doc *document.Document) (any, error) {
		return unsafeExpansionOf(doc, cfg), nil
	}).Reads(need.Pipeline)
}

func unsafeExpansionOf(doc *document.Document, cfg configgitlab.UnsafeVariableExpansion) unsafeExpansionInput {
	return unsafeExpansionInput{
		Scripts: jobScripts(doc.CI),
		Config: unsafeExpansionSettings{
			DangerousVariables: append([]string{}, cfg.DangerousVariables...),
			AllowedPatterns:    append([]string{}, cfg.AllowedPatterns...),
		},
	}
}
