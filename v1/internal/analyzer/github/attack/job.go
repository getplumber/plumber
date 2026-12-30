package attack

import (
	"cmp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

const (
	runControl      = "workflow.run"
	triggersControl = "workflow.triggers"

	workflowRun = "workflow_run"
)

type link struct {
	Code string   `json:"code"`
	File string   `json:"file"`
	Line int      `json:"line"`
	Refs []string `json:"refs"`
}

type job struct {
	Link         link                  `json:"link"`
	File         string                `json:"file"`
	Line         int                   `json:"line"`
	State        string                `json:"state"`
	Events       []event               `json:"events"`
	Conditions   []condition           `json:"conditions"`
	Environments []environment         `json:"environments"`
	Secrets      []document.Secret     `json:"secrets"`
	Permissions  []document.Permission `json:"permissions"`

	place document.Place
}

type event struct {
	Name     string   `json:"name"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Types    []string `json:"types"`
	Upstream []string `json:"upstream"`
}

type condition struct {
	Text     string   `json:"text"`
	Excludes []string `json:"excludes"`
}

type environment struct {
	Event  string   `json:"event"`
	Name   string   `json:"name"`
	Unread string   `json:"unread"`
	File   string   `json:"file"`
	Line   int      `json:"line"`
	Known  bool     `json:"known"`
	Rules  []string `json:"rules"`
}

func jobsWith(doc *document.Document, findings []finding.Finding, control string) []job {
	links := map[string][]finding.Finding{}
	for _, f := range findings {
		if f.Control == control && len(f.Refs) > 0 {
			links[f.File] = append(links[f.File], f)
		}
	}
	out := []job{}
	if len(links) == 0 {
		return out
	}
	for _, host := range doc.Hosts() {
		var events []event
		for _, place := range host.Places {
			for _, f := range links[place.File] {
				if f.Job != place.Job {
					continue
				}
				if events == nil {
					events = eventsOf(doc, host.Started)
				}
				out = append(out, job{
					Link: link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs},
					File: host.Workflow.Plumber.Path, Line: host.Job.Plumber.Line,
					State: stateOf(doc, host.Started), Events: events,
					Conditions:   conditions(slices.Concat(host.Conditions, place.ConditionsAt(f.Line)), events),
					Environments: environments(doc, host.Environments, events),
					Secrets:      append([]document.Secret{}, host.Secrets...),
					Permissions:  append([]document.Permission{}, host.Permissions...),
					place:        place,
				})
			}
		}
	}
	return out
}

func stateOf(doc *document.Document, w *model.Workflow) string {
	for _, s := range doc.WorkflowStates {
		if s.Path == w.Plumber.Path {
			return s.State
		}
	}
	return ""
}

func eventsOf(doc *document.Document, w *model.Workflow) []event {
	out := []event{}
	for _, name := range (document.Run{Workflow: w}).Events() {
		on := w.On[name]
		e := event{Name: name, File: w.Plumber.Path, Line: on.Plumber.Line, Types: append([]string{}, on.Types...), Upstream: []string{}}
		if name == workflowRun {
			for _, other := range doc.Workflows {
				if slices.Contains(on.Workflows, cmp.Or(other.Name, other.Plumber.Path)) && !strings.HasPrefix(stateOf(doc, other), "disabled") {
					e.Upstream = append(e.Upstream, other.On.Events()...)
				}
			}
		}
		out = append(out, e)
	}
	return out
}

func conditions(ifs []string, events []event) []condition {
	out := []condition{}
	for _, text := range ifs {
		c := condition{Text: expression.OneLine(expression.Unwrap(text)), Excludes: []string{}}
		for _, e := range events {
			if expression.Excludes(text, strangerFacts(e.Name)) {
				c.Excludes = append(c.Excludes, e.Name)
			}
		}
		out = append(out, c)
	}
	return out
}

func environments(doc *document.Document, asked []document.Environment, events []event) []environment {
	out := []environment{}
	for _, a := range asked {
		for _, e := range events {
			facts := strangerFacts(e.Name)
			name, known := expression.Text(a.Name, facts)
			skipped := slices.ContainsFunc(a.Conditions, func(text string) bool { return expression.Excludes(text, facts) })
			if skipped || name == "" && a.Unread == "" {
				continue
			}
			env := environment{Event: e.Name, Name: name, Unread: a.Unread, File: a.File, Line: a.Line, Known: known && a.Unread == "" && doc.Environments != nil, Rules: []string{}}
			for _, set := range doc.Environments {
				if strings.EqualFold(set.Name, name) {
					for _, rule := range set.ProtectionRules {
						env.Rules = append(env.Rules, rule.Type)
					}
				}
			}
			out = append(out, env)
		}
	}
	return out
}

func strangerFacts(event string) map[string]string {
	repository, fork := expression.Own("repository"), expression.Own("fork")
	return map[string]string{
		"github.event_name":                                   event,
		"github.repository":                                   repository,
		"github.event.repository.full_name":                   repository,
		"github.event.pull_request.base.repo.full_name":       repository,
		"github.event.pull_request.head.repo.full_name":       fork,
		"github.event.pull_request.head.repo.fork":            "true",
		"github.event.workflow_run.event":                     "pull_request",
		"github.event.workflow_run.head_repository.fork":      "true",
		"github.event.workflow_run.head_repository.full_name": fork,
	}
}
