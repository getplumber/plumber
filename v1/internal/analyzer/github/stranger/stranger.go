// Package stranger says how a workflow runs when a stranger starts it.
package stranger

import (
	"maps"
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
		if !slices.ContainsFunc(names, func(name string) bool { return matches(w, name) }) {
			continue
		}
		for _, name := range w.On.Events() {
			out = append(out, Upstream{Event: name, State: StateOf(doc, w), Types: append([]string{}, w.On[name].Types...)})
		}
	}
	return out
}

func Known(doc *document.Document, name string) bool {
	return slices.ContainsFunc(doc.Workflows, func(w *model.Workflow) bool { return matches(w, name) })
}

func matches(w *model.Workflow, name string) bool {
	return w.Name == name || w.Name == "" && strings.HasSuffix("/"+w.Plumber.Path, "/"+name)
}

func Excluded(ifs []string, events []Event) []string {
	out := []string{}
	for _, e := range events {
		facts := knownValuesOf(e)
		for _, object := range authored[e.Name] {
			facts = withRoles(facts, object)
		}
		if slices.ContainsFunc(ifs, func(text string) bool { return excludes(text, facts) }) {
			out = append(out, e.Key)
		}
	}
	return out
}

func excludes(text string, all []map[string]string) bool {
	return !slices.ContainsFunc(all, func(facts map[string]string) bool { return !expression.Excludes(text, facts) })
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
			facts := knownValuesOf(e)
			switch {
			case excludes(text, facts):
				c.Excludes = append(c.Excludes, e.Key)
			case excludes("!("+inner+")", facts):
				c.Always = append(c.Always, e.Key)
			}
		}
		out = append(out, c)
	}
	return out
}

const (
	pullRequest       = "pull_request"
	pullRequestTarget = "pull_request_target"
	comment           = "comment"
	discussion        = "discussion"
	issue             = "issue"
	review            = "review"
)

var (
	authored = map[string][]string{
		"discussion_comment":          {comment, discussion},
		"issue_comment":               {comment, issue},
		"issues":                      {issue},
		"pull_request_review":         {pullRequest, review},
		"pull_request_review_comment": {comment, pullRequest},
		discussion:                    {discussion},
		pullRequestTarget:             {pullRequest},
	}
	withFork = []string{"opened", "reopened", "synchronize"}
)

func knownValuesOf(e Event) []map[string]string {
	facts := KnownValues(e)
	for _, object := range []string{comment, discussion, issue, pullRequest, review} {
		if !slices.Contains(authored[e.Name], object) {
			facts[roleOf(object)] = expression.Null
		}
	}
	out := []map[string]string{facts}
	if mayLoseFork(e) {
		deleted := maps.Clone(facts)
		for _, field := range []string{"fork", "full_name", "owner.login"} {
			deleted["github.event.pull_request.head.repo."+field] = expression.Null
		}
		out = append(out, deleted)
	}
	return out
}

func mayLoseFork(e Event) bool {
	return e.Name == pullRequestTarget && slices.ContainsFunc(e.Types, func(t string) bool { return !slices.Contains(withFork, t) })
}

func withRoles(all []map[string]string, object string) []map[string]string {
	var out []map[string]string
	for _, facts := range all {
		for _, role := range []string{"NONE", "CONTRIBUTOR", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER"} {
			known := maps.Clone(facts)
			known[roleOf(object)] = role
			out = append(out, known)
		}
	}
	return out
}

func roleOf(object string) string {
	return "github.event." + object + ".author_association"
}

func KnownValues(e Event) map[string]string {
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
	case pullRequestTarget, "pull_request_review", "pull_request_review_comment":
		facts["github.event.pull_request.base.repo.full_name"] = repository
		facts["github.event.pull_request.head.repo.full_name"] = fork
		facts["github.event.pull_request.head.repo.fork"] = "true"
		facts["github.event.pull_request.head.repo.owner.login"] = stranger
	case workflowRun:
		facts["github.event.workflow_run.event"] = e.Upstream.Event
		facts["github.event.workflow_run.head_repository.fork"] = "false"
		facts["github.event.workflow_run.head_repository.full_name"] = repository
		facts["github.event.workflow_run.head_repository.owner.login"] = owner
		if strings.HasPrefix(e.Upstream.Event, pullRequest) {
			facts["github.event.workflow_run.head_repository.fork"] = "true"
			facts["github.event.workflow_run.head_repository.full_name"] = fork
			facts["github.event.workflow_run.head_repository.owner.login"] = stranger
		}
	default:
		facts["github.event.pull_request"] = expression.Null
	}
	return facts
}
