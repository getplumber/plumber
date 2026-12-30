// Package run prepares what the checks of github.workflow.run decide on.
package run

import (
	"fmt"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/dataflow"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type envInjectionInput struct {
	Writes []envWrite          `json:"writes"`
	Events map[string][]string `json:"events"`
}

type envWrite struct {
	File   string           `json:"file"`
	Line   int              `json:"line"`
	Job    string           `json:"job"`
	Target string           `json:"target"`
	Values []dataflow.Value `json:"values"`
}

func EnvInjection(cfg configworkflow.EnvInjection) check.Check {
	return check.New("env_injection", "github.workflow.run.env_injection", cfg, func(doc *document.Document) (any, error) {
		return envInjectionInput{Writes: envWrites(doc), Events: fileEvents(doc)}, nil
	}).WithNeeds(need.WithPaths(need.Workflows, need.Imports)...)
}

func envWrites(doc *document.Document) []envWrite {
	out := []envWrite{}
	for tracer, step := range dataflow.Steps(doc) {
		file := step.Workflow.Plumber.Path
		writes, limit := tracer.Writes(step.Job, step.Step)
		dataflow.NotFollowed(doc, fmt.Sprintf("the writes of the script at %s:%d", file, step.Run.Line), limit)
		for _, w := range writes {
			out = append(out, envWrite{File: file, Line: w.Line, Job: step.Job.ID, Target: w.File, Values: w.Values})
		}
	}
	return out
}
