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

const workflowRun = "workflow_run"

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
	Started      string                `json:"started"`
	CacheWrite   *link                 `json:"cache_write,omitempty"`

	place document.Place
}

type event struct {
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Types    []string `json:"types"`
	Upstream upstream `json:"upstream"`
}

type upstream struct {
	Event string   `json:"event"`
	State string   `json:"state"`
	Types []string `json:"types"`
}

type condition struct {
	Text     string   `json:"text"`
	Excludes []string `json:"excludes"`
	Always   []string `json:"always"`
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

func linkOf(f finding.Finding) link {
	return link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs}
}

func jobsWith(doc *document.Document, findings []finding.Finding, checks []string) []job {
	links := map[string][]finding.Finding{}
	for _, f := range findings {
		if f.Links(checks) {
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
					Link: linkOf(f),
					File: host.Workflow.Plumber.Path, Line: host.Job.Plumber.Line,
					State: stateOf(doc, host.Started), Events: events,
					Conditions:   conditions(slices.Concat(host.Conditions, place.ConditionsAt(f.Line), f.Conditions), events),
					Environments: environments(doc, host.Environments, events),
					Secrets:      append([]document.Secret{}, host.Secrets...),
					Permissions:  append([]document.Permission{}, host.Permissions...),
					Started:      host.Started.Plumber.Path,
					CacheWrite:   cacheWrite(findings, host),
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
		e := event{Key: name, Name: name, File: w.Plumber.Path, Line: on.Plumber.Line, Types: append([]string{}, on.Types...), Upstream: upstream{Types: []string{}}}
		if name != workflowRun {
			out = append(out, e)
			continue
		}
		for _, before := range upstreams(doc, on.Workflows) {
			e.Key, e.Upstream = name+" after "+before.Event, before
			out = append(out, e)
		}
	}
	return out
}

func upstreams(doc *document.Document, names []string) []upstream {
	var out []upstream
	for _, w := range doc.Workflows {
		if !slices.Contains(names, cmp.Or(w.Name, w.Plumber.Path)) {
			continue
		}
		for _, name := range w.On.Events() {
			out = append(out, upstream{Event: name, State: stateOf(doc, w), Types: append([]string{}, w.On[name].Types...)})
		}
	}
	return out
}

func conditions(ifs []string, events []event) []condition {
	out := []condition{}
	for i, text := range ifs {
		if slices.Contains(ifs[:i], text) {
			continue
		}
		inner := expression.Unwrap(text)
		c := condition{Text: expression.OneLine(inner), Excludes: []string{}, Always: []string{}}
		for _, e := range events {
			facts := strangerFacts(e)
			switch {
			case expression.Excludes(text, facts):
				c.Excludes = append(c.Excludes, e.Key)
			case expression.Excludes("!("+inner+")", facts):
				c.Always = append(c.Always, e.Key)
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
			facts := strangerFacts(e)
			name, known := expression.Text(a.Name, facts)
			skipped := slices.ContainsFunc(a.Conditions, func(text string) bool { return expression.Excludes(text, facts) })
			if skipped || name == "" && a.Unread == "" {
				continue
			}
			env := environment{Event: e.Key, Name: name, Unread: a.Unread, File: a.File, Line: a.Line, Known: known && a.Unread == "" && doc.Environments != nil, Rules: []string{}}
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

func strangerFacts(e event) map[string]string {
	repository, fork := expression.Own("repository"), expression.Own("fork")
	facts := map[string]string{
		"github.event_name":                                   e.Name,
		"github.repository":                                   repository,
		"github.event.repository.full_name":                   repository,
		"github.event.pull_request.base.repo.full_name":       expression.Null,
		"github.event.pull_request.head.repo.full_name":       expression.Null,
		"github.event.pull_request.head.repo.fork":            expression.Null,
		"github.event.workflow_run.event":                     expression.Null,
		"github.event.workflow_run.head_repository.fork":      expression.Null,
		"github.event.workflow_run.head_repository.full_name": expression.Null,
	}
	switch e.Name {
	case "pull_request_target":
		facts["github.event.pull_request.base.repo.full_name"] = repository
		facts["github.event.pull_request.head.repo.full_name"] = fork
		facts["github.event.pull_request.head.repo.fork"] = "true"
	case workflowRun:
		facts["github.event.workflow_run.event"] = e.Upstream.Event
		facts["github.event.workflow_run.head_repository.fork"] = "false"
		facts["github.event.workflow_run.head_repository.full_name"] = repository
		if strings.HasPrefix(e.Upstream.Event, "pull_request") {
			facts["github.event.workflow_run.head_repository.fork"] = "true"
			facts["github.event.workflow_run.head_repository.full_name"] = fork
		}
	default:
		facts["github.event.pull_request"] = expression.Null
	}
	return facts
}
