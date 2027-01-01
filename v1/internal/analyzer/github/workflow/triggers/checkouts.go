// Package triggers prepares what the checks of github.workflow.triggers decide on.
package triggers

import (
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/dataflow"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/finding"
)

type checkout struct {
	File   string           `json:"file"`
	Line   int              `json:"line"`
	Job    string           `json:"job"`
	Refs   []checkoutRef    `json:"refs"`
	Events []stranger.Event `json:"events"`
}

type checkoutRef struct {
	Ref      string          `json:"ref"`
	Excludes []string        `json:"excludes"`
	Via      []finding.Place `json:"via,omitempty"`
}

func checkoutsOf(doc *document.Document) []checkout {
	out := []checkout{}
	runs := doc.Runs()
	for tracer, step := range dataflow.Steps(doc) {
		ref := refOf(step.Step, step.Workflow.Plumber.Reference)
		if ref == "" {
			continue
		}
		file := step.Workflow.Plumber.Path
		sources, limit := tracer.Sources(ref, step.Job, step.Step)
		dataflow.NotFollowed(doc, fmt.Sprintf("the ref of the checkout at %s:%d", file, step.Plumber.Line), limit)
		events := open(doc, runs[file], model.Conditions(step.Job.If, step.If))
		out = append(out, checkout{
			File: file, Line: step.Plumber.Line, Job: step.Job.ID,
			Refs: refs(ref, sources, events), Events: events,
		})
	}
	return out
}

func open(doc *document.Document, runs []document.Run, ifs []string) []stranger.Event {
	out := []stranger.Event{}
	for _, r := range runs {
		events := started(doc, r.Workflow)
		excluded := stranger.Excluded(slices.Concat(r.Conditions, ifs), events)
		for _, e := range events {
			if slices.Contains(excluded, e.Key) {
				continue
			}
			if i := slices.IndexFunc(out, func(o stranger.Event) bool { return o.Key == e.Key }); i >= 0 {
				out[i].Types = slices.Concat(out[i].Types, e.Types)
				continue
			}
			out = append(out, e)
		}
	}
	return out
}

func started(doc *document.Document, w *model.Workflow) []stranger.Event {
	const follows = "workflow_run"
	events := stranger.EventsOf(doc, w)
	on, ok := w.On[follows]
	unknown := len(on.Workflows) == 0 || slices.ContainsFunc(on.Workflows, func(name string) bool { return !stranger.Known(doc, name) })
	if ok && unknown {
		for _, upstream := range []string{"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"} {
			events = append(events, stranger.Event{
				Key: follows + " after an unknown workflow on " + upstream, Name: follows, File: w.Plumber.Path, Line: on.Plumber.Line,
				Types: []string{}, Upstream: stranger.Upstream{Event: upstream, Types: []string{}},
			})
		}
	}
	return events
}

func refOf(step model.Step, from model.Reference) string {
	ref, ok := model.ActionReference(step.Uses, from)
	if !ok || model.FoldName(ref.Name()) != model.CheckoutAction {
		return ""
	}
	value, _ := model.Lookup(step.With, "ref")
	return value.Value
}

func refs(written string, sources []dataflow.Source, events []stranger.Event) []checkoutRef {
	text := expression.Unwrap(written)
	out := []checkoutRef{}
	if !slices.ContainsFunc(sources, func(s dataflow.Source) bool { return s.Ref == text }) {
		out = append(out, checkoutRef{Ref: text, Excludes: []string{}})
	}
	for _, s := range sources {
		excluded := stranger.Excluded(s.Conditions, events)
		for _, e := range events {
			if len(s.Events)+len(s.Via) > 0 && !slices.Contains(s.Events, e.Name) {
				excluded = append(excluded, e.Key)
			}
		}
		out = append(out, checkoutRef{Ref: s.Ref, Excludes: excluded, Via: s.Via})
	}
	return out
}
