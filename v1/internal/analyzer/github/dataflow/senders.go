package dataflow

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

const (
	everyInput = "*"
	sentWork   = 100
	maxReading = math.MaxInt
)

type sender struct {
	tracer *Tracer
	scope  scope
	with   map[string]model.Scalar
	place  finding.Place
	ifs    []string
}

type callee struct {
	defaults map[string]model.Input
	senders  []sender
	at       map[finding.Place]int
}

type received struct {
	sources []Source
	limit   string
}

type callGraph struct {
	unscoped *Tracer
	callees  map[string]*callee
	events   map[string][]string
	started  map[string][]string
	inputs   map[string]received
	calls    map[string]call
	reading  map[string]int
	oldest   int
}

func newCallGraph(doc *document.Document, steps []document.Step, tracers map[*model.Workflow]*Tracer) *callGraph {
	g := &callGraph{unscoped: New(&model.Workflow{}), callees: map[string]*callee{}, events: doc.Events(), started: map[string][]string{}, inputs: map[string]received{}, calls: map[string]call{}, reading: map[string]int{}, oldest: maxReading}
	workflows := doc.WorkflowsByKey()
	for _, w := range doc.AllWorkflows() {
		for _, job := range w.Jobs {
			ref, ok := model.WorkflowReference(job.Uses, w.Plumber.Reference)
			called := workflows[ref.Key()]
			if !ok || called == nil {
				continue
			}
			g.add(called.Plumber.Path, called.On["workflow_call"].Inputs, sender{
				tracer: tracers[w], scope: scope{id: job.ID + " call", job: job}, with: byLowerName(job.With),
				place: finding.Place{File: w.Plumber.Path, Line: job.Plumber.UsesLine}, ifs: model.Conditions(job.If),
			})
		}
	}
	for _, s := range steps {
		ref, ok := model.ActionReference(s.Uses, s.Workflow.Plumber.Reference)
		action := doc.Action(ref)
		if !ok || action == nil {
			continue
		}
		t := tracers[s.Workflow]
		g.add(action.Plumber.Path, action.Inputs, sender{
			tracer: t, scope: t.job(s.Job).inner("with", s.Env), with: byLowerName(s.With),
			place: finding.Place{File: s.Workflow.Plumber.Path, Line: s.Plumber.Line}, ifs: model.Conditions(s.Job.If, s.If),
		})
	}
	return g
}

func (g *callGraph) add(path string, defaults map[string]model.Input, s sender) {
	c := g.callees[path]
	if c == nil {
		c = &callee{defaults: byLowerName(defaults), at: map[finding.Place]int{}}
		g.callees[path] = c
	}
	if _, shared := c.at[s.place]; shared {
		c.at[s.place] = -1
	} else {
		c.at[s.place] = len(c.senders)
	}
	c.senders = append(c.senders, s)
}

func (g *callGraph) input(path, name, member string) (r received, sent bool) {
	if g == nil || g.callees[path] == nil {
		return received{}, false
	}
	name = strings.ToLower(name)
	key := path + " " + name + " " + member
	if found, known := g.inputs[key]; known {
		return found, true
	}
	if depth, unfinished := g.reading[key]; unfinished {
		g.oldest = min(g.oldest, depth)
		return received{}, true
	}
	depth := len(g.reading)
	g.reading[key] = depth
	w := g.unscoped.walk()
	var out []Source
	for _, s := range g.callees[path].senders {
		values := g.valuesOf(path, name, s)
		if w.exhausted(len(values)) {
			break
		}
		for _, value := range values {
			if !strings.Contains(value.text, "${{") {
				continue
			}
			if member != "" && strings.EqualFold(expression.Unwrap(value.text), "toJSON(inputs)") {
				value.text = "${{ inputs." + member + " }}"
			}
			if w.exhausted(sentWork) {
				break
			}
			sources, limit := g.sources(value, s)
			w.stopped(limit)
			out = w.collect(out, sources)
		}
	}
	r = received{sources: w.distinct(out), limit: w.limit}
	delete(g.reading, key)
	if g.oldest >= depth {
		g.inputs[key], g.oldest = r, maxReading
	}
	return r, true
}

type sentValue struct {
	text   string
	tracer *Tracer
	scope  scope
}

func (g *callGraph) valuesOf(path, name string, s sender) []sentValue {
	if name != everyInput {
		return []sentValue{g.valueOf(path, name, s)}
	}
	names := slices.AppendSeq(slices.Collect(maps.Keys(s.with)), maps.Keys(g.callees[path].defaults))
	slices.Sort(names)
	var values []sentValue
	for _, name := range slices.Compact(names) {
		values = append(values, g.valueOf(path, name, s))
	}
	return values
}

func (g *callGraph) valueOf(path, name string, s sender) sentValue {
	if written, ok := s.with[name]; ok {
		return sentValue{written.Value, s.tracer, s.scope}
	}
	return sentValue{g.callees[path].defaults[name].Default.Value, g.unscoped, scope{id: "default"}}
}

func (g *callGraph) sources(value sentValue, s sender) (sources []Source, limit string) {
	w := value.tracer.walk()
	for _, source := range g.startedBy(s.place.File, s.ifs, under(s.ifs, w.text(value.text, value.scope))) {
		if context, _, _ := strings.Cut(source.Ref, "."); !strings.EqualFold(context, "github") {
			continue
		}
		source.Via = append(slices.Clone(source.Via), s.place)
		sources = append(sources, source)
	}
	return sources, w.limit
}

func (g *callGraph) startedBy(path string, ifs []string, sources []Source) []Source {
	if g == nil || !slices.ContainsFunc(sources, func(s Source) bool { return s.Events == nil }) {
		return sources
	}
	out := slices.Clone(sources)
	for i := range out {
		if out[i].Events == nil {
			out[i].Events = []string{}
			for _, conditions := range [][]string{slices.Concat(ifs, out[i].Conditions), ifs, nil} {
				if events := g.eventsOf(path, conditions); len(events) > 0 {
					out[i].Events = events
					break
				}
			}
		}
	}
	return out
}

func (g *callGraph) eventsOf(path string, ifs []string) []string {
	key := fmt.Sprintf("%q", append([]string{path}, ifs...))
	if events, known := g.started[key]; known {
		return events
	}
	events := slices.DeleteFunc(slices.Clone(g.events[path]), func(event string) bool {
		facts := map[string]string{"github.event_name": event}
		return event != "workflow_call" && slices.ContainsFunc(ifs, func(text string) bool { return expression.Excludes(text, facts) })
	})
	g.started[key] = events
	return events
}

type call struct {
	inputs document.Inputs
	runs   bool
}

func (g *callGraph) call(path string, via []finding.Place) call {
	unread := call{runs: true}
	if len(via) == 0 || g.callees[path] == nil {
		return unread
	}
	key := fmt.Sprint(path, via)
	if c, known := g.calls[key]; known {
		return c
	}
	last := via[len(via)-1]
	made := unread
	if i, found := g.callees[path].at[last]; found && i >= 0 {
		s, from := g.callees[path].senders[i], g.call(last.File, via[:len(via)-1])
		made = call{inputs: document.Passed(g.callees[path].defaults, s.with, from.inputs), runs: from.reach(s.ifs)}
	}
	g.calls[key] = made
	return made
}

func (c call) reach(ifs []string) bool {
	return c.runs && !slices.ContainsFunc(ifs, func(text string) bool { return expression.NeverTrue(text, c.inputs) })
}

func (g *callGraph) reaching(path string, ifs []string, sources []Source) []Source {
	if g == nil || !slices.ContainsFunc(sources, func(s Source) bool { return len(s.Via) > 0 }) {
		return sources
	}
	return slices.DeleteFunc(slices.Clone(sources), func(s Source) bool { return !g.call(path, s.Via).reach(ifs) })
}

func byLowerName[V any](values map[string]V) map[string]V {
	out := make(map[string]V, len(values))
	for name, value := range values {
		out[strings.ToLower(name)] = value
	}
	return out
}
