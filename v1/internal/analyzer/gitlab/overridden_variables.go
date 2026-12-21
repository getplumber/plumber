package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type overriddenVariablesInput struct {
	Variables []writtenVariable          `json:"variables"`
	Config    overriddenVariablesSetting `json:"config"`
}

type overriddenVariablesSetting struct {
	Variables []string `json:"variables"`
}

func overriddenVariables(cfg configgitlab.OverriddenVariables) check.Check {
	return check.New("overridden_variables", "gitlab.pipeline.overridden_variables", cfg, func(doc *Document) (any, error) {
		return overriddenVariablesOf(doc, cfg), nil
	}).Reads(pipeline, check.Optional(variables))
}

func overriddenVariablesOf(doc *Document, cfg configgitlab.OverriddenVariables) overriddenVariablesInput {
	return overriddenVariablesInput{
		Variables: writtenVariables(doc.CI),
		Config:    overriddenVariablesSetting{Variables: append([]string{}, cfg.Variables...)},
	}
}
