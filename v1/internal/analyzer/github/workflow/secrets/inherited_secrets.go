package secrets

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type inheritedInput struct {
	Calls []workflowCall `json:"calls"`
}

type workflowCall struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Job     string `json:"job"`
	Uses    string `json:"uses"`
	Secrets string `json:"secrets"`
}

func InheritedSecrets(cfg configworkflow.InheritedSecrets) check.Check {
	return check.New("inherited_secrets", "github.workflow.secrets.inherited_secrets", cfg, func(doc *document.Document) (any, error) {
		return inheritedInput{Calls: workflowCalls(doc)}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func workflowCalls(doc *document.Document) []workflowCall {
	out := []workflowCall{}
	text := document.Budget{}
	for _, w := range doc.AllWorkflows() {
		for _, job := range w.Jobs {
			if job.Uses == "" || job.Secrets == nil {
				continue
			}
			passed := job.Secrets.Inherit
			if !text.Spend(w.Plumber.Path, job.Uses, passed.Value) {
				break
			}
			out = append(out, workflowCall{File: w.Plumber.Path, Line: passed.Line, Job: job.ID, Uses: job.Uses, Secrets: passed.Value})
		}
	}
	text.Report(doc, "the calls")
	return out
}
