package variables

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type overriddenVariablesInput struct {
	Variables []document.WrittenVariable `json:"variables"`
	Config    overriddenVariablesSetting `json:"config"`
}

type overriddenVariablesSetting struct {
	Variables []string `json:"variables"`
}

func OverriddenVariables(cfg configci.OverriddenVariables) check.Check {
	return check.New("overridden_variables", "gitlab.ci.variables.overridden_variables", cfg, func(doc *document.Document) (any, error) {
		return overriddenVariablesOf(doc, cfg), nil
	}).WithNeeds(need.Pipeline)
}

func overriddenVariablesOf(doc *document.Document, cfg configci.OverriddenVariables) overriddenVariablesInput {
	return overriddenVariablesInput{
		Variables: document.WrittenVariables(doc.CI),
		Config:    overriddenVariablesSetting{Variables: append([]string{}, cfg.Variables...)},
	}
}
