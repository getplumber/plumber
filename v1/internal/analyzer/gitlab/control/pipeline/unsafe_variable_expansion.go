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

type jobScript struct {
	Job  string `json:"job"`
	Text string `json:"text"`
	File string `json:"file"`
	Line int    `json:"line"`
}

type unsafeExpansionSettings struct {
	DangerousVariables []string `json:"dangerous_variables"`
	AllowedPatterns    []string `json:"allowed_patterns"`
}

func UnsafeVariableExpansion(cfg configgitlab.UnsafeVariableExpansion) check.Check {
	return check.New("unsafe_variable_expansion", "gitlab.pipeline.unsafe_variable_expansion", cfg, func(doc *document.Document) (any, error) {
		return unsafeExpansionOf(doc, cfg), nil
	}).Reads(need.Pipeline, check.Optional(need.Variables))
}

func unsafeExpansionOf(doc *document.Document, cfg configgitlab.UnsafeVariableExpansion) unsafeExpansionInput {
	in := unsafeExpansionInput{
		Scripts: []jobScript{},
		Config: unsafeExpansionSettings{
			DangerousVariables: append([]string{}, cfg.DangerousVariables...),
			AllowedPatterns:    append([]string{}, cfg.AllowedPatterns...),
		},
	}
	for _, job := range doc.CI.Jobs {
		for _, s := range job.Scripts {
			in.Scripts = append(in.Scripts, jobScript{Job: job.Name, Text: s.Text, File: s.File, Line: s.Line})
		}
	}
	return in
}
