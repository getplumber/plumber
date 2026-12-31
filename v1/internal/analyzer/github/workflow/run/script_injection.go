package run

import (
	"fmt"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/dataflow"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type scriptInjectionInput struct {
	Lines []scriptLine `json:"lines"`
}

type scriptLine struct {
	File        string             `json:"file"`
	Line        int                `json:"line"`
	Job         string             `json:"job"`
	Expressions []scriptExpression `json:"expressions"`
}

type scriptExpression struct {
	Text    string              `json:"text"`
	SafeAs  dataflow.Transforms `json:"safe_as"`
	Sources []dataflow.Source   `json:"sources"`
}

func ScriptInjection(cfg configworkflow.ScriptInjection) check.Check {
	return check.New("script_injection", "github.workflow.run.script_injection", cfg, func(doc *document.Document) (any, error) {
		return scriptInjectionInput{Lines: scriptLines(doc)}, nil
	}).WithNeeds(need.WithPaths(need.Workflows, need.Imports)...)
}

func scriptLines(doc *document.Document) []scriptLine {
	out := []scriptLine{}
	for tracer, step := range dataflow.Steps(doc) {
		file := step.Workflow.Plumber.Path
		script, _ := step.Script()
		expressions, limit := tracer.Expressions(step.Job, step.Step)
		dataflow.NotFollowed(doc, fmt.Sprintf("the expressions of the script at %s:%d", file, script.Line), limit)
		last := 0
		for _, e := range expressions {
			if e.Line != last {
				out = append(out, scriptLine{File: file, Line: e.Line, Job: step.Job.ID})
				last = e.Line
			}
			line := &out[len(out)-1]
			line.Expressions = append(line.Expressions, scriptExpression{Text: e.Text, SafeAs: e.SafeAs, Sources: e.Sources})
		}
	}
	return out
}
