package workflow

import (
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/trace"
)

const checkoutAction = "actions/checkout"

type checkout struct {
	File       string         `json:"file"`
	Line       int            `json:"line"`
	Job        string         `json:"job"`
	Refs       []trace.Source `json:"refs"`
	Conditions []string       `json:"conditions"`
	Runs       []run          `json:"runs"`
}

type run struct {
	Events     []string `json:"events"`
	Workflows  []string `json:"workflows"`
	Conditions []string `json:"conditions"`
}

func checkoutsOf(doc *document.Document) []checkout {
	out := []checkout{}
	started := map[string][]run{}
	for file, runs := range doc.Runs() {
		started[file] = runsOf(runs)
	}
	var tracer *trace.Tracer
	var workflow *model.Workflow
	for _, step := range doc.AllSteps() {
		ref := checkoutRef(step.Step, step.Workflow.Reference)
		if ref == "" {
			continue
		}
		if workflow != step.Workflow {
			workflow, tracer = step.Workflow, trace.New(step.Workflow)
		}
		sources, limit := tracer.Sources(ref, step.Job, step.Step)
		if limit != "" {
			doc.Degraded.NotRead(fmt.Sprintf("the ref of the checkout at %s:%d", workflow.Path, step.Line), limit)
		}
		out = append(out, checkout{
			File: workflow.Path, Line: step.Line, Job: step.Job.ID,
			Refs:       refs(ref, sources),
			Conditions: model.Conditions(step.Job.If, step.If),
			Runs:       append([]run{}, started[workflow.Path]...),
		})
	}
	return out
}

func checkoutRef(step model.Step, from model.Reference) string {
	ref, ok := model.ActionReference(step.Uses, from)
	if !ok || model.FoldName(ref.Name()) != checkoutAction {
		return ""
	}
	value, _ := model.Lookup(step.With, "ref")
	return value
}

func refs(written string, sources []trace.Source) []trace.Source {
	text := expression.Unwrap(written)
	if slices.ContainsFunc(sources, func(s trace.Source) bool { return s.Ref == text }) {
		return sources
	}
	return append([]trace.Source{{Ref: text, Conditions: []string{}}}, sources...)
}

func runsOf(runs []document.Run) []run {
	out := []run{}
	for _, r := range runs {
		out = append(out, run{
			Events:     r.Events(),
			Workflows:  append([]string{}, r.Workflow.On["workflow_run"].Workflows...),
			Conditions: r.Conditions,
		})
	}
	return out
}
