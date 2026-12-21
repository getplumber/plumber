package gitlab

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type overriddenVariablesInput struct {
	Variables []ownedVariable            `json:"variables"`
	Config    overriddenVariablesSetting `json:"config"`
}

type ownedVariable struct {
	writtenVariable

	Own bool `json:"own"`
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
	in := overriddenVariablesInput{
		Variables: []ownedVariable{},
		Config:    overriddenVariablesSetting{Variables: append([]string{}, cfg.Variables...)},
	}
	for _, v := range writtenVariables(doc.CI) {
		in.Variables = append(in.Variables, ownedVariable{writtenVariable: v, Own: slices.Contains(doc.CI.ProjectFiles, v.File)})
	}
	return in
}
