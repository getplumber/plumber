package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

type script struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Job     string `json:"job"`
	Text    string `json:"text"`
	Literal bool   `json:"literal"`
}

func scripts(doc *document.Document) []script {
	out := []script{}
	text := document.Budget{}
	for _, step := range doc.AllSteps() {
		if step.Run == (model.Scalar{}) || !text.Spend(step.Workflow.Plumber.Path, step.Job.ID, step.Run.Value) {
			continue
		}
		out = append(out, script{
			File: step.Workflow.Plumber.Path, Line: step.Run.Line, Job: step.Job.ID,
			Text: step.Run.Value, Literal: step.Run.Literal,
		})
	}
	text.Report(doc, "the scripts")
	return out
}
