package document

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const (
	EverySecret = "*"
	everyScope  = "*"

	maxHostDepth = 10
	maxPlaces    = 20_000
)

type Host struct {
	Started     *model.Workflow
	Workflow    *model.Workflow
	Job         model.Job
	Conditions  []string
	Secrets     []Secret
	Permissions []Permission
	Places      []Place
}

type Place struct {
	File       string
	Job        string
	Steps      []model.Step
	Conditions []string
}

type Secret struct {
	Name string `json:"name"`
	File string `json:"file"`
	Line int    `json:"line"`
}

type Permission struct {
	Scope string `json:"scope"`
	Level string `json:"level"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

func (p Place) ConditionsAt(line int) []string {
	conditions := slices.Clone(p.Conditions)
	for _, s := range slices.Backward(p.Steps) {
		if s.Plumber.Line <= line {
			return append(conditions, model.Conditions(s.If)...)
		}
	}
	return conditions
}

func (d *Document) Hosts() []Host {
	h := hosts{workflows: d.workflowsByKey(), actions: d.actionsByKey(), left: maxPlaces}
	for _, w := range d.Workflows {
		if len(Run{Workflow: w}.Events()) > 0 {
			h.workflow(w, caller{started: w, passes: func(name string) []string { return []string{name} }})
		}
	}
	if h.left < 0 {
		d.Degraded.NotRead("the attack paths of the workflows", "their jobs run too many actions")
	}
	return h.found
}

type hosts struct {
	workflows map[string]*model.Workflow
	actions   map[string]*model.Action
	found     []Host
	left      int
}

type caller struct {
	started     *model.Workflow
	conditions  []string
	passes      func(name string) []string
	permissions []Permission
	limited     bool
	depth       int
}

func (h *hosts) workflow(w *model.Workflow, from caller) {
	for _, job := range w.Jobs {
		h.left--
		if h.left < 0 {
			return
		}
		permissions, limited := granted(w, job, from)
		conditions := slices.Concat(from.conditions, model.Conditions(job.If))
		if ref, ok := model.WorkflowReference(job.Uses, w.Plumber.Reference); ok {
			if called := h.workflows[ref.Key()]; called != nil && from.depth < maxHostDepth {
				h.workflow(called, caller{
					started: from.started, conditions: conditions, passes: passedSecrets(job.Secrets, from.passes),
					permissions: permissions, limited: limited, depth: from.depth + 1,
				})
			}
			continue
		}
		host := Host{
			Started: from.started, Workflow: w, Job: job, Conditions: conditions,
			Secrets: secretsOf(w, job, from.passes), Permissions: permissions,
			Places: []Place{{File: w.Plumber.Path, Job: job.ID, Steps: job.Steps}},
		}
		h.places(&host, job.Steps, w.Plumber.Reference, nil, nil)
		h.found = append(h.found, host)
	}
}

func (h *hosts) places(host *Host, steps []model.Step, from model.Reference, conditions []string, inside []*model.Action) {
	for _, s := range steps {
		ref, ok := model.ActionReference(s.Uses, from)
		a := h.actions[ref.Key()]
		if !ok || a == nil || len(inside) == maxHostDepth || slices.Contains(inside, a) {
			continue
		}
		h.left--
		if h.left < 0 {
			return
		}
		under := slices.Concat(conditions, model.Conditions(s.If))
		host.Places = append(host.Places, Place{File: a.Plumber.Path, Steps: a.Runs.Steps, Conditions: under})
		h.places(host, a.Runs.Steps, a.Plumber.Reference, under, append(slices.Clone(inside), a))
	}
}

func passedSecrets(secrets *model.Secrets, from func(string) []string) func(string) []string {
	switch {
	case secrets == nil:
		return func(string) []string { return nil }
	case secrets.Inherit.Value != "":
		return from
	}
	return func(name string) []string {
		var out []string
		for key, value := range secrets.Named {
			if name != EverySecret && !strings.EqualFold(key, name) {
				continue
			}
			for _, ref := range secretsIn(value.Value) {
				out = append(out, from(ref)...)
			}
		}
		return out
	}
}

func secretsOf(w *model.Workflow, job model.Job, passes func(string) []string) []Secret {
	lines := map[string]int{}
	add := func(s model.Scalar) {
		for _, e := range expression.Locate(s.Value) {
			for _, ref := range secretsIn(e.Text) {
				for _, name := range passes(ref) {
					if line, seen := lines[name]; !seen || s.LineAt(e.Line) < line {
						lines[name] = s.LineAt(e.Line)
					}
				}
			}
		}
	}
	groups := []map[string]model.Scalar{w.Env, job.Env}
	for _, s := range job.Steps {
		add(s.Run)
		groups = append(groups, s.Env, s.With)
	}
	containers := job.Services
	if job.Container != nil {
		containers = append(slices.Clone(containers), *job.Container)
	}
	for _, c := range containers {
		groups = append(groups, c.Env, c.Credentials)
	}
	for _, group := range groups {
		for _, value := range group {
			add(value)
		}
	}
	var out []Secret
	for _, name := range slices.Sorted(maps.Keys(lines)) {
		out = append(out, Secret{Name: name, File: w.Plumber.Path, Line: lines[name]})
	}
	return out
}

func secretsIn(text string) []string {
	var out []string
	for _, ref := range expression.References(text) {
		context, name, _ := strings.Cut(ref, ".")
		switch {
		case !strings.EqualFold(context, "secrets") || strings.EqualFold(name, "GITHUB_TOKEN"):
		case name == "" || name == "*":
			out = append(out, EverySecret)
		default:
			out = append(out, name)
		}
	}
	return out
}

func granted(w *model.Workflow, job model.Job, from caller) (permissions []Permission, limited bool) {
	p := job.Permissions
	if p == nil {
		p = w.Permissions
	}
	if p == nil {
		return from.permissions, from.limited
	}
	at := func(scope, level string) Permission {
		return Permission{Scope: scope, Level: level, File: w.Plumber.Path, Line: p.Line}
	}
	var asked []Permission
	switch value := p.Value.(type) {
	case string:
		asked = append(asked, at(everyScope, strings.TrimSuffix(value, "-all")))
	case map[string]string:
		for _, scope := range slices.Sorted(maps.Keys(value)) {
			asked = append(asked, at(scope, value[scope]))
		}
	}
	if !from.limited {
		return asked, true
	}
	return slices.DeleteFunc(asked, func(p Permission) bool {
		return p.Level == "write" && !slices.ContainsFunc(from.permissions, func(q Permission) bool {
			return q.Level == "write" && (q.Scope == p.Scope || q.Scope == everyScope)
		})
	}), true
}
