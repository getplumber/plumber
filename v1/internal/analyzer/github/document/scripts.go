package document

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/remotecode"
)

type Script struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Job     string `json:"job"`
	Text    string `json:"text"`
	Literal bool   `json:"literal"`
	Missing string `json:"missing"`
}

func (d *Document) Scripts() []Script {
	out := []Script{}
	text := Budget{}
	for _, step := range d.AllSteps() {
		if step.Run == (model.Scalar{}) || !text.Spend(step.Workflow.Plumber.Path, step.Job.ID, step.Run.Value) {
			continue
		}
		out = append(out, Script{
			File: step.Workflow.Plumber.Path, Line: step.Run.Line, Job: step.Job.ID,
			Text: step.Run.Value, Literal: step.Run.Literal, Missing: remotecode.MissingTool(step.Run.Value),
		})
	}
	text.Report(d, "the scripts")
	return out
}
