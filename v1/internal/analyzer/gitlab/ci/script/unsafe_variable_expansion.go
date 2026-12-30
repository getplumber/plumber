package script

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type unsafeExpansionInput struct {
	Scripts []jobScript             `json:"scripts"`
	Config  unsafeExpansionSettings `json:"config"`
}

type unsafeExpansionSettings struct {
	DangerousVariables []string `json:"dangerous_variables"`
	AllowedPatterns    []string `json:"allowed_patterns"`
}

func UnsafeVariableExpansion(cfg configci.UnsafeVariableExpansion) check.Check {
	return check.New("unsafe_variable_expansion", "gitlab.ci.script.unsafe_variable_expansion", cfg, func(doc *document.Document) (any, error) {
		return unsafeExpansionOf(doc, cfg), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.SettingsVariables))
}

func unsafeExpansionOf(doc *document.Document, cfg configci.UnsafeVariableExpansion) unsafeExpansionInput {
	return unsafeExpansionInput{
		Scripts: jobScripts(doc.CI),
		Config: unsafeExpansionSettings{
			DangerousVariables: append([]string{}, cfg.DangerousVariables...),
			AllowedPatterns:    append([]string{}, cfg.AllowedPatterns...),
		},
	}
}
