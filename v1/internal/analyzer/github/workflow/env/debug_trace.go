// Package env prepares what the checks of github.workflow.env decide on.
package env

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type debugTraceInput struct {
	Variables []variable         `json:"variables"`
	Scripts   []document.Script  `json:"scripts"`
	Config    debugTraceSettings `json:"config"`
}

type variable struct {
	File  string `json:"file"`
	Line  int    `json:"line"`
	Job   string `json:"job"`
	Scope string `json:"scope,omitempty"`
	Name  string `json:"name"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

type debugTraceSettings struct {
	ForbiddenVariables []string `json:"forbidden_variables"`
}

func DebugTrace(cfg configworkflow.DebugTrace) check.Check {
	return check.New("debug_trace", "github.workflow.env.debug_trace", cfg, func(doc *document.Document) (any, error) {
		forbidden := make([]string, 0, len(cfg.ForbiddenVariables))
		for _, name := range cfg.ForbiddenVariables {
			forbidden = append(forbidden, strings.ToUpper(name))
		}
		return debugTraceInput{Variables: variables(doc), Scripts: doc.Scripts(), Config: debugTraceSettings{ForbiddenVariables: forbidden}}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func variables(doc *document.Document) []variable {
	out := []variable{}
	text := document.Budget{}
	add := func(file, job, scope string, env map[string]model.Scalar) {
		if !text.Spend(file) {
			return
		}
		for _, name := range slices.Sorted(maps.Keys(env)) {
			if v := env[name]; text.Spend(file, job, name, v.Value) {
				out = append(out, variable{File: file, Line: v.Line, Job: job, Scope: scope, Name: name, Key: strings.ToUpper(name), Value: v.Value})
			}
		}
	}
	for _, w := range doc.AllWorkflows() {
		add(w.Plumber.Path, "", "workflow", w.Env)
		for _, job := range w.Jobs {
			add(w.Plumber.Path, job.ID, "", job.Env)
		}
	}
	for _, step := range doc.AllSteps() {
		add(step.Workflow.Plumber.Path, step.Job.ID, "", step.Env)
	}
	text.Report(doc, "the variables")
	return out
}
