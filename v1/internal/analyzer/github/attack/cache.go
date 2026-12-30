package attack

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
	"github.com/getplumber/plumber/v1/internal/finding"
)

var cacheChecks = []string{"workflow.triggers.untrusted_cache_writes"}

type restorer struct {
	Name        string                `json:"name"`
	File        string                `json:"file"`
	Line        int                   `json:"line"`
	Started     string                `json:"started"`
	State       string                `json:"state"`
	CacheMode   string                `json:"cache_mode"`
	Steps       []usedAction          `json:"steps"`
	Secrets     []document.Secret     `json:"secrets"`
	Permissions []document.Permission `json:"permissions"`
}

type usedAction struct {
	Uses     string            `json:"uses"`
	Inputs   map[string]string `json:"inputs"`
	Read     bool              `json:"read"`
	Followed bool              `json:"followed"`
	Events   []string          `json:"events"`
	File     string            `json:"file"`
	Line     int               `json:"line"`
}

func cacheWrite(findings []finding.Finding, run document.JobRun) *attack.Link {
	for _, f := range findings {
		if f.HasRefsFrom(cacheChecks) && f.File == run.CacheMode.File && f.Job == run.CacheMode.Job {
			out := attack.LinkOf(f)
			return &out
		}
	}
	return nil
}

func restorers(doc *document.Document, jobs []job) []restorer {
	out := []restorer{}
	if !slices.ContainsFunc(jobs, func(j job) bool { return j.CacheWrite != nil }) {
		return out
	}
	for _, run := range doc.JobRuns() {
		if len(run.Secrets) == 0 && len(run.Permissions) == 0 {
			continue
		}
		out = append(out, restorer{
			Name: run.Job.ID, File: run.Workflow.Plumber.Path, Line: run.Job.Plumber.Line,
			Started: run.Started.Plumber.Path, State: stranger.StateOf(doc, run.Started), CacheMode: run.CacheMode.Value, Steps: usedActions(doc, run),
			Secrets:     append([]document.Secret{}, run.Secrets...),
			Permissions: append([]document.Permission{}, run.Permissions...),
		})
	}
	return out
}

func usedActions(doc *document.Document, run document.JobRun) []usedAction {
	out := []usedAction{}
	events := (document.Run{Workflow: run.Started}).Events()
	for _, place := range run.Places {
		given := literalInputs(doc, place)
		for i, s := range place.Steps {
			if s.Uses == "" || given != nil && expression.NeverTrue(s.If, given) {
				continue
			}
			inputs, read := effectiveInputs(doc, s)
			out = append(out, usedAction{
				Uses: s.Uses, Inputs: inputs, Read: read, Followed: place.Followed(i),
				Events: eventsWithout(events, slices.Concat(run.Conditions, place.Conditions, model.Conditions(s.If))),
				File:   place.File, Line: s.Plumber.Line,
			})
		}
	}
	return out
}

func eventsWithout(events, ifs []string) []string {
	out := []string{}
	for _, name := range events {
		facts := map[string]string{"github.event_name": name}
		if !slices.ContainsFunc(ifs, func(text string) bool { return expression.Excludes(text, facts) }) {
			out = append(out, name)
		}
	}
	return out
}

func effectiveInputs(doc *document.Document, s model.Step) (inputs map[string]string, read bool) {
	defaults := map[string]string{}
	if ref, ok := model.ActionReference(s.Uses, model.Reference{}); ok {
		if a := doc.Action(ref); a != nil {
			read = true
			for name, input := range a.Inputs {
				defaults[strings.ToLower(name)] = input.Default.Value
			}
		}
	}
	maps.Copy(defaults, stranger.Inputs(s))
	return defaults, read
}

func literalInputs(doc *document.Document, place document.Place) map[string]string {
	call, called := place.Call()
	if !called {
		return nil
	}
	inputs, _ := effectiveInputs(doc, call)
	maps.DeleteFunc(inputs, func(_, value string) bool { return strings.Contains(value, "${{") })
	return inputs
}
