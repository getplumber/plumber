package workflow

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type invalidInput struct {
	Workflows []invalidWorkflow `json:"workflows"`
}

type invalidWorkflow struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

func InvalidWorkflows(cfg configgithub.InvalidWorkflows) check.Check {
	return check.New("invalid_workflows", "github.workflow.invalid_workflows", cfg, func(doc *document.Document) (any, error) {
		in := invalidInput{Workflows: []invalidWorkflow{}}
		for _, w := range doc.Invalid {
			in.Workflows = append(in.Workflows, invalidWorkflow{File: w.Path, Error: w.Err.Error()})
		}
		return in, nil
	}).Reads(need.Workflows)
}
