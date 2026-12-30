// Package syntax prepares what the checks of github.workflow.syntax decide on.
package syntax

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type invalidInput struct {
	Workflows []invalidWorkflow `json:"workflows"`
}

type invalidWorkflow struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

func InvalidWorkflows(cfg configworkflow.InvalidWorkflows) check.Check {
	return check.New("invalid_workflows", "github.workflow.syntax.invalid_workflows", cfg, func(doc *document.Document) (any, error) {
		in := invalidInput{Workflows: []invalidWorkflow{}}
		for _, w := range doc.Invalid {
			in.Workflows = append(in.Workflows, invalidWorkflow{File: w.Path, Error: w.Err.Error()})
		}
		return in, nil
	}).WithNeeds(need.Workflows)
}
