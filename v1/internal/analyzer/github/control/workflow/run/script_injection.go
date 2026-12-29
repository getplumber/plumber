package run

import (
	"fmt"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/trace"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/pkg/config/github/workflow"
)

type scriptInjectionInput struct {
	Lines  []scriptLine        `json:"lines"`
	Events map[string][]string `json:"events"`
}

type scriptLine struct {
	File        string             `json:"file"`
	Line        int                `json:"line"`
	Job         string             `json:"job"`
	Expressions []scriptExpression `json:"expressions"`
}

type scriptExpression struct {
	Text          string         `json:"text"`
	QuotedHeredoc bool           `json:"quoted_heredoc"`
	Sources       []trace.Source `json:"sources"`
}

func ScriptInjection(cfg configworkflow.ScriptInjection) check.Check {
	return check.New("script_injection", "github.workflow.run.script_injection", cfg, func(doc *document.Document) (any, error) {
		return scriptInjectionInput{Lines: scriptLines(doc), Events: fileEvents(doc)}, nil
	}).Reads(need.WithPaths(need.Workflows, need.Imports)...)
}

func scriptLines(doc *document.Document) []scriptLine {
	out := []scriptLine{}
	for tracer, step := range trace.Steps(doc) {
		file := step.Workflow.Plumber.Path
		expressions, limit := tracer.Expressions(step.Job, step.Step)
		trace.NotFollowed(doc, fmt.Sprintf("the expressions of the script at %s:%d", file, step.Run.Line), limit)
		last := 0
		for _, e := range expressions {
			if e.Line != last {
				out = append(out, scriptLine{File: file, Line: e.Line, Job: step.Job.ID})
				last = e.Line
			}
			line := &out[len(out)-1]
			line.Expressions = append(line.Expressions, scriptExpression{Text: e.Text, QuotedHeredoc: e.Literal, Sources: e.Sources})
		}
	}
	return out
}
