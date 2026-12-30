package attack

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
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

type placedFinding struct {
	finding finding.Finding
	host    document.Host
	place   document.Place
}

func placed(hosts []document.Host, findings []finding.Finding, checks []string) []placedFinding {
	type spot struct{ file, job string }
	links := map[spot][]finding.Finding{}
	for _, f := range findings {
		if f.HasRefsFrom(checks) {
			at := spot{f.File, f.Job}
			links[at] = append(links[at], f)
		}
	}
	var out []placedFinding
	for _, host := range hosts {
		for _, place := range host.Places {
			for _, f := range links[spot{place.File, place.Job}] {
				out = append(out, placedFinding{f, host, place})
			}
		}
	}
	return out
}

func jobsWith(doc *document.Document, findings []finding.Finding, checks []string) []job {
	out := []job{}
	started := map[*model.Workflow][]stranger.Event{}
	for _, at := range placed(doc.Hosts(), findings, checks) {
		host := at.host
		events, seen := started[host.Started]
		if !seen {
			events = stranger.EventsOf(doc, host.Started)
			started[host.Started] = events
		}
		out = append(out, job{
			Link: linkOf(at.finding),
			File: host.Workflow.Plumber.Path, Line: host.Job.Plumber.Line,
			State: stranger.StateOf(doc, host.Started), Events: events,
			Conditions:   stranger.ConditionsOf(slices.Concat(host.Conditions, at.place.ConditionsAt(at.finding.Line), at.finding.Conditions), events),
			Environments: environments(doc, host.Environments, events),
			Secrets:      append([]document.Secret{}, host.Secrets...),
			Permissions:  append([]document.Permission{}, host.Permissions...),
			Started:      host.Started.Plumber.Path,
			CacheWrite:   cacheWrite(findings, host),
			place:        at.place,
		})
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
