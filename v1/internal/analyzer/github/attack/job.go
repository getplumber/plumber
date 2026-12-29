package attack

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/finding"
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
	Events       []stranger.Event      `json:"events"`
	Conditions   []stranger.Condition  `json:"conditions"`
	Environments []environment         `json:"environments"`
	Secrets      []document.Secret     `json:"secrets"`
	Permissions  []document.Permission `json:"permissions"`
	Started      string                `json:"started"`
	CacheWrite   *link                 `json:"cache_write,omitempty"`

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
		var events []stranger.Event
		for _, place := range host.Places {
			for _, f := range links[place.File] {
				if f.Job != place.Job {
					continue
				}
				if events == nil {
					events = stranger.EventsOf(doc, host.Started)
				}
				out = append(out, job{
					Link: linkOf(f),
					File: host.Workflow.Plumber.Path, Line: host.Job.Plumber.Line,
					State: stranger.StateOf(doc, host.Started), Events: events,
					Conditions:   stranger.ConditionsOf(slices.Concat(host.Conditions, place.ConditionsAt(f.Line), f.Conditions), events),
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

func environments(doc *document.Document, asked []document.Environment, events []stranger.Event) []environment {
	out := []environment{}
	for _, a := range asked {
		for _, e := range events {
			facts := stranger.Facts(e)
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
