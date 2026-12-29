package stranger

import (
	"cmp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const workflowRun = "workflow_run"

type Event struct {
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Types    []string `json:"types"`
	Upstream Upstream `json:"upstream"`
}

type Upstream struct {
	Event string   `json:"event"`
	State string   `json:"state"`
	Types []string `json:"types"`
}

type Condition struct {
	Text     string   `json:"text"`
	Excludes []string `json:"excludes"`
	Always   []string `json:"always"`
}

func StateOf(doc *document.Document, w *model.Workflow) string {
	for _, s := range doc.WorkflowStates {
		if s.Path == w.Plumber.Path {
			return s.State
		}
	}
	return ""
}

func EventsOf(doc *document.Document, w *model.Workflow) []Event {
	out := []Event{}
	for _, name := range (document.Run{Workflow: w}).Events() {
		on := w.On[name]
		e := Event{Key: name, Name: name, File: w.Plumber.Path, Line: on.Plumber.Line, Types: append([]string{}, on.Types...), Upstream: Upstream{Types: []string{}}}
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

func upstreams(doc *document.Document, names []string) []Upstream {
	var out []Upstream
	for _, w := range doc.Workflows {
		if !slices.Contains(names, cmp.Or(w.Name, w.Plumber.Path)) {
			continue
		}
		for _, name := range w.On.Events() {
			out = append(out, Upstream{Event: name, State: StateOf(doc, w), Types: append([]string{}, w.On[name].Types...)})
		}
	}
	return out
}

func ConditionsOf(ifs []string, events []Event) []Condition {
	out := []Condition{}
	for i, text := range ifs {
		if slices.Contains(ifs[:i], text) {
			continue
		}
		inner := expression.Unwrap(text)
		c := Condition{Text: expression.OneLine(inner), Excludes: []string{}, Always: []string{}}
		for _, e := range events {
			facts := Facts(e)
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

func Facts(e Event) map[string]string {
	repository, fork := expression.Own("repository"), expression.Own("fork")
	owner, stranger := expression.Own("owner"), expression.Own("stranger")
	facts := map[string]string{
		"github.repository_owner":                               owner,
		"github.event.repository.owner.login":                   owner,
		"github.event.pull_request.head.repo.owner.login":       expression.Null,
		"github.event.workflow_run.head_repository.owner.login": expression.Null,
		"github.event_name":                                     e.Name,
		"github.repository":                                     repository,
		"github.event.repository.full_name":                     repository,
		"github.event.pull_request.base.repo.full_name":         expression.Null,
		"github.event.pull_request.head.repo.full_name":         expression.Null,
		"github.event.pull_request.head.repo.fork":              expression.Null,
		"github.event.workflow_run.event":                       expression.Null,
		"github.event.workflow_run.head_repository.fork":        expression.Null,
		"github.event.workflow_run.head_repository.full_name":   expression.Null,
	}
	switch e.Name {
	case "pull_request_target":
		facts["github.event.pull_request.base.repo.full_name"] = repository
		facts["github.event.pull_request.head.repo.full_name"] = fork
		facts["github.event.pull_request.head.repo.fork"] = "true"
		facts["github.event.pull_request.head.repo.owner.login"] = stranger
	case workflowRun:
		facts["github.event.workflow_run.event"] = e.Upstream.Event
		facts["github.event.workflow_run.head_repository.fork"] = "false"
		facts["github.event.workflow_run.head_repository.full_name"] = repository
		facts["github.event.workflow_run.head_repository.owner.login"] = owner
		if strings.HasPrefix(e.Upstream.Event, "pull_request") {
			facts["github.event.workflow_run.head_repository.fork"] = "true"
			facts["github.event.workflow_run.head_repository.full_name"] = fork
			facts["github.event.workflow_run.head_repository.owner.login"] = stranger
		}
	default:
		facts["github.event.pull_request"] = expression.Null
	}
	return facts
}
