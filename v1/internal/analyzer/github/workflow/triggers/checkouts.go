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
	starts, gates := startsOf(doc), newGates(doc)
	for tracer, step := range dataflow.Steps(doc) {
		ref := refOf(step.Step)
		if ref == "" {
			continue
		}
		file := step.Workflow.Plumber.Path
		sources, limit := tracer.Sources(ref, step.Job, step.Step)
		dataflow.NotFollowed(doc, fmt.Sprintf("the ref of the checkout at %s:%d", file, step.Plumber.Line), limit)
		events := gates.open(starts.of(doc, file, step.Job.ID), model.Conditions(step.If))
		out = append(out, checkout{
			File: file, Line: step.Plumber.Line, Job: step.Job.ID,
			Refs: refs(ref, sources, events), Events: events,
		})
	}
	return out
}

const maxStarts = 64

type jobSteps struct {
	file string
	job  string
}

type start struct {
	workflow   *model.Workflow
	conditions []string
}

type starts map[jobSteps][]start

func (s starts) of(doc *document.Document, file, job string) []start {
	if found := s[jobSteps{file, job}]; len(found) > 0 {
		return found
	}
	var out []start
	for _, w := range doc.StartedBy()[file] {
		out = append(out, start{workflow: w})
	}
	return out
}

func startsOf(doc *document.Document) starts {
	out := starts{}
	for _, run := range doc.JobRuns() {
		for _, place := range run.Places {
			if slices.ContainsFunc(place.Steps, func(s model.Step) bool { return s.UsesAction(model.CheckoutAction) }) {
				at := jobSteps{place.File, place.Job}
				out[at] = withStart(out[at], start{workflow: run.Started, conditions: slices.Concat(run.Conditions, place.Conditions)})
			}
		}
	}
	return out
}

func withStart(starts []start, s start) []start {
	guarded := 0
	for _, other := range starts {
		if other.workflow != s.workflow {
			continue
		}
		if len(other.conditions) == 0 || slices.Equal(other.conditions, s.conditions) {
			return starts
		}
		guarded++
	}
	if guarded == maxStarts {
		s.conditions = nil
	}
	return append(starts, s)
}

type gates struct {
	doc      *document.Document
	started  map[*model.Workflow][]stranger.Event
	excluded map[condition][]string
}

type condition struct {
	workflow *model.Workflow
	text     string
}

func newGates(doc *document.Document) gates {
	return gates{doc: doc, started: map[*model.Workflow][]stranger.Event{}, excluded: map[condition][]string{}}
}

func (g gates) open(starts []start, ifs []string) []stranger.Event {
	out := []stranger.Event{}
	for _, r := range starts {
		for _, e := range g.passing(r.workflow, slices.Concat(r.conditions, ifs)) {
			if i := slices.IndexFunc(out, func(o stranger.Event) bool { return o.Key == e.Key }); i >= 0 {
				for _, t := range e.Types {
					if !slices.Contains(out[i].Types, t) {
						out[i].Types = append(slices.Clone(out[i].Types), t)
					}
				}
				continue
			}
			out = append(out, e)
		}
	}
	return out
}

func (g gates) passing(w *model.Workflow, ifs []string) []stranger.Event {
	events, known := g.started[w]
	if !known {
		events = started(g.doc, w)
		g.started[w] = events
	}
	excluded := map[string]bool{}
	for _, text := range ifs {
		at := condition{w, text}
		keys, known := g.excluded[at]
		if !known {
			keys = stranger.Excluded([]string{text}, events)
			g.excluded[at] = keys
		}
		for _, key := range keys {
			excluded[key] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(events), func(e stranger.Event) bool { return excluded[e.Key] })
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

func refOf(step model.Step) string {
	if !step.UsesAction(model.CheckoutAction) {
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
