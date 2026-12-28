package triggers

import (
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/trace"
)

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
	for tracer, step := range trace.Steps(doc) {
		ref := checkoutRef(step.Step, step.Workflow.Plumber.Reference)
		if ref == "" {
			continue
		}
		file := step.Workflow.Plumber.Path
		sources, limit := tracer.Sources(ref, step.Job, step.Step)
		trace.NotFollowed(doc, fmt.Sprintf("the ref of the checkout at %s:%d", file, step.Plumber.Line), limit)
		out = append(out, checkout{
			File: file, Line: step.Plumber.Line, Job: step.Job.ID,
			Refs:       refs(ref, sources),
			Conditions: model.Conditions(step.Job.If, step.If),
			Runs:       append([]run{}, started[file]...),
		})
	}
	return out
}

func checkoutRef(step model.Step, from model.Reference) string {
	ref, ok := model.ActionReference(step.Uses, from)
	if !ok || model.FoldName(ref.Name()) != model.CheckoutAction {
		return ""
	}
	value, _ := model.Lookup(step.With, "ref")
	return value.Value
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
