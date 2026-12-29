package attack

import (
	"cmp"
	"context"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

const workflowRun = "workflow_run"

type injectedTextInput struct {
	Jobs []injectedJob `json:"jobs"`
}

type injectedJob struct {
	Link        link                  `json:"link"`
	File        string                `json:"file"`
	Job         string                `json:"job"`
	Line        int                   `json:"line"`
	Events      []event               `json:"events"`
	Conditions  []condition           `json:"conditions"`
	Environment model.Scalar          `json:"environment"`
	Secrets     []document.Secret     `json:"secrets"`
	Permissions []document.Permission `json:"permissions"`
}

type link struct {
	Code string   `json:"code"`
	File string   `json:"file"`
	Line int      `json:"line"`
	Refs []string `json:"refs"`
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

func InjectedText(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	links := map[string][]finding.Finding{}
	for _, f := range findings {
		if len(f.Refs) > 0 {
			links[f.File] = append(links[f.File], f)
		}
	}
	if len(links) == 0 {
		return nil, nil
	}
	return policy.Paths(ctx, "github.attack.injected_text", injectedTextInput{Jobs: injectedJobs(doc, links)})
}

func injectedJobs(doc *document.Document, links map[string][]finding.Finding) []injectedJob {
	out := []injectedJob{}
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
				out = append(out, injectedJob{
					Link: link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs},
					File: host.Workflow.Plumber.Path, Job: host.Job.ID, Line: host.Job.Plumber.Line, Events: events,
					Conditions:  conditions(slices.Concat(host.Conditions, place.ConditionsAt(f.Line)), events),
					Environment: host.Job.Environment,
					Secrets:     append([]document.Secret{}, host.Secrets...),
					Permissions: append([]document.Permission{}, host.Permissions...),
				})
			}
		}
	}
	return out
}

func eventsOf(doc *document.Document, w *model.Workflow) []event {
	out := []event{}
	for _, name := range (document.Run{Workflow: w}).Events() {
		on := w.On[name]
		e := event{Name: name, File: w.Plumber.Path, Line: on.Plumber.Line, Types: append([]string{}, on.Types...), Upstream: []string{}}
		if name == workflowRun {
			for _, other := range doc.Workflows {
				if slices.Contains(on.Workflows, cmp.Or(other.Name, other.Plumber.Path)) {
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
