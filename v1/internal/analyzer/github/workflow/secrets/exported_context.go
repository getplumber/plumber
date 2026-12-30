// Package secrets prepares what the checks of github.workflow.secrets decide on.
package secrets

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type exportedInput struct {
	Expressions []located `json:"expressions"`
}

type located struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Job  string `json:"job"`
	Text string `json:"text"`
}

func ExportedContext(cfg configworkflow.ExportedContext) check.Check {
	return check.New("exported_context", "github.workflow.secrets.exported_context", cfg, func(doc *document.Document) (any, error) {
		return exportedInput{Expressions: expressions(doc)}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

type collector struct {
	seen map[located]bool
	text document.Budget
	out  []located
}

func expressions(doc *document.Document) []located {
	c := collector{seen: map[located]bool{}, text: document.Budget{}, out: []located{}}
	for _, w := range doc.AllWorkflows() {
		c.values(w.Plumber.Path, "", w.Env)
		for _, job := range w.Jobs {
			c.values(w.Plumber.Path, job.ID, job.Env, job.Outputs, job.With)
			if job.Secrets != nil {
				c.values(w.Plumber.Path, job.ID, job.Secrets.Named)
			}
		}
	}
	for _, step := range doc.AllSteps() {
		c.value(step.Workflow.Plumber.Path, step.Job.ID, step.Run)
		c.values(step.Workflow.Plumber.Path, step.Job.ID, step.Env, step.With)
	}
	c.text.Report(doc, "the expressions")
	return c.out
}

func (c *collector) values(file, job string, groups ...map[string]model.Scalar) {
	for _, group := range groups {
		for _, name := range slices.Sorted(maps.Keys(group)) {
			c.value(file, job, group[name])
		}
	}
}

func (c *collector) value(file, job string, s model.Scalar) {
	key := located{File: file, Line: s.Line, Job: job, Text: s.Value}
	if c.seen[key] || !strings.Contains(s.Value, "${{") || !c.text.Spend(file, s.Value) {
		return
	}
	c.seen[key] = true
	for _, e := range expression.Locate(s.Value) {
		c.out = append(c.out, located{File: file, Line: s.LineAt(e.Line), Job: job, Text: expression.OneLine(e.Text)})
	}
}
