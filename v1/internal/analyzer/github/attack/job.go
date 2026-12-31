package attack

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
	"github.com/getplumber/plumber/v1/internal/finding"
)

type job struct {
	Link         attack.Link           `json:"link"`
	Texts        []finding.Text        `json:"texts"`
	File         string                `json:"file"`
	Line         int                   `json:"line"`
	State        string                `json:"state"`
	Events       []stranger.Event      `json:"events"`
	Conditions   []stranger.Condition  `json:"conditions"`
	Environments []environment         `json:"environments"`
	Secrets      []document.Secret     `json:"secrets"`
	Permissions  []document.Permission `json:"permissions"`
	Started      string                `json:"started"`
	CacheWrite   *attack.Link          `json:"cache_write,omitempty"`

	place document.Place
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

type placedFinding struct {
	finding finding.Finding
	run     document.JobRun
	place   document.Place
}

func placed(runs []document.JobRun, findings []finding.Finding, checks []string) []placedFinding {
	type spot struct{ file, job string }
	links := map[spot][]finding.Finding{}
	for _, f := range findings {
		if f.HasRefsFrom(checks) {
			at := spot{f.File, f.Job}
			links[at] = append(links[at], f)
		}
	}
	var out []placedFinding
	for _, run := range runs {
		for _, place := range run.Places {
			for _, f := range links[spot{place.File, place.Job}] {
				if reached, ok := reaching(f, place); ok {
					out = append(out, placedFinding{reached, run, place})
				}
			}
		}
	}
	return out
}

func reaching(f finding.Finding, place document.Place) (reached finding.Finding, ok bool) {
	if len(f.Texts) == 0 {
		return f, true
	}
	var texts []finding.Text
	for _, t := range f.Texts {
		if place.GoesThrough(t.Via) {
			texts = append(texts, t)
		}
	}
	return f.WithTexts(texts), len(texts) > 0
}

func jobsWith(doc *document.Document, findings []finding.Finding, checks []string) []job {
	out := []job{}
	started := map[*model.Workflow][]stranger.Event{}
	for _, at := range placed(doc.JobRuns(), findings, checks) {
		run := at.run
		events, seen := started[run.Started]
		if !seen {
			events = stranger.EventsOf(doc, run.Started)
			started[run.Started] = events
		}
		out = append(out, job{
			Link: attack.LinkOf(at.finding), Texts: append([]finding.Text{}, at.finding.Texts...),
			File: run.Workflow.Plumber.Path, Line: run.Job.Plumber.Line,
			State: stranger.StateOf(doc, run.Started), Events: events,
			Conditions:   stranger.ConditionsOf(slices.Concat(run.Conditions, at.place.ConditionsAt(at.finding.Line), at.finding.Conditions), events),
			Environments: environments(doc, run.Environments, events),
			Secrets:      append([]document.Secret{}, run.Secrets...),
			Permissions:  append([]document.Permission{}, run.Permissions...),
			Started:      run.Started.Plumber.Path,
			CacheWrite:   cacheWrite(findings, run),
			place:        at.place,
		})
	}
	return out
}

func environments(doc *document.Document, asked []document.Environment, events []stranger.Event) []environment {
	out := []environment{}
	for _, a := range asked {
		for _, e := range events {
			facts := stranger.KnownValues(e)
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
