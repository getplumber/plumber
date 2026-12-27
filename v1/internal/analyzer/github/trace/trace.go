package trace

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const (
	maxConditionalSources = 64
	maxSources            = 256
	maxConditions         = 16
)

var runnerVariables = map[string]string{
	"GITHUB_BASE_REF": "github.base_ref",
	"GITHUB_HEAD_REF": "github.head_ref",
	"GITHUB_REF":      "github.ref",
	"GITHUB_REF_NAME": "github.ref_name",
	"GITHUB_SHA":      "github.sha",
}

type Source struct {
	Ref        string   `json:"ref"`
	Conditions []string `json:"conditions"`
}

type Tracer struct {
	workflow *model.Workflow
	steps    map[string]*step
}

type step struct {
	scope scope
	ifs   []string
}

func New(w *model.Workflow) *Tracer {
	return &Tracer{workflow: w, steps: map[string]*step{}}
}

func (t *Tracer) Sources(text string, job model.Job, s model.Step) (sources []Source, limit string) {
	w := walk{Tracer: t, done: map[string][]Source{}}
	sources = w.text(text, t.job(job).inner("with", s.Env))
	return sources, w.limit
}

type scope struct {
	id     string
	job    model.Job
	envs   []map[string]string
	script script
}

func (t *Tracer) job(job model.Job) scope {
	return scope{id: job.ID, job: job, envs: []map[string]string{job.Env, t.workflow.Env}}
}

func (s scope) inner(id string, env map[string]string) scope {
	s.id += " " + id
	s.envs = append([]map[string]string{env}, s.envs...)
	return s
}

func (s scope) outer(i int) scope {
	return scope{id: s.job.ID, job: s.job, envs: s.envs[i+1:]}
}

func (s scope) key(name string) string {
	return s.id + " " + strconv.Itoa(len(s.envs)) + " " + name
}

type walk struct {
	*Tracer

	done  map[string][]Source
	limit string
}

func (w *walk) stopped(limit string) {
	w.limit = cmp.Or(w.limit, limit)
}

func (w *walk) text(text string, s scope) []Source {
	var out []Source
	for _, e := range expression.All(text) {
		refs, complete := expression.Values(e)
		if !complete {
			w.stopped(fmt.Sprintf("an expression is nested more than %d levels deep", expression.MaxDepth))
		}
		for _, ref := range refs {
			key := s.key(ref)
			if _, seen := w.done[key]; !seen {
				w.done[key] = nil
				w.done[key] = w.reference(ref, s)
			}
			out = w.collect(out, w.done[key])
		}
	}
	return w.distinct(out)
}

func (w *walk) reference(ref string, s scope) []Source {
	parts := strings.Split(ref, ".")
	switch context := strings.ToLower(parts[0]); {
	case context == "env" && len(parts) == 2:
		for i, env := range s.envs {
			if value, ok := model.Lookup(env, parts[1]); ok {
				return w.text(value, s.outer(i))
			}
		}
	case len(parts) != 4 || !strings.EqualFold(parts[2], "outputs"):
	case context == "needs":
		if sources, ok := w.jobOutput(parts[1], parts[3]); ok {
			return sources
		}
	case context == "steps":
		if sources, ok := w.stepOutput(parts[1], parts[3], s.job); ok {
			return sources
		}
	}
	return []Source{{Ref: ref, Conditions: []string{}}}
}

func (w *walk) jobOutput(id, name string) ([]Source, bool) {
	i := slices.IndexFunc(w.workflow.Jobs, func(j model.Job) bool { return strings.EqualFold(j.ID, id) })
	if i < 0 {
		return nil, false
	}
	job := w.workflow.Jobs[i]
	value, ok := model.Lookup(job.Outputs, name)
	if !ok {
		return nil, false
	}
	return under(model.Conditions(job.If), w.text(value, w.job(job))), true
}

func (w *walk) stepOutput(id, name string, job model.Job) (sources []Source, ok bool) {
	s := w.step(id, job)
	if s == nil {
		return nil, false
	}
	if s.scope.script.limit != "" {
		w.stopped(fmt.Sprintf("the script of step %s %s", id, s.scope.script.limit))
	}
	for _, o := range s.scope.script.outputs {
		if strings.EqualFold(o.name, name) {
			ok = true
			sources = w.collect(sources, w.pieces(o.value, s.scope))
		}
	}
	return under(s.ifs, w.distinct(sources)), ok
}

func (t *Tracer) step(id string, job model.Job) *step {
	key := job.ID + " " + strings.ToLower(id)
	if s, read := t.steps[key]; read {
		return s
	}
	var found *step
	i := slices.IndexFunc(job.Steps, func(s model.Step) bool { return s.ID != "" && strings.EqualFold(s.ID, id) })
	if i >= 0 && job.Steps[i].Run != "" {
		s := job.Steps[i]
		found = &step{scope: t.job(job).inner("step "+key, s.Env), ifs: model.Conditions(s.If)}
		found.scope.script = parseScript(s.Run)
	}
	t.steps[key] = found
	return found
}

func (w *walk) pieces(pieces []piece, s scope) []Source {
	var out []Source
	seen := map[piece]bool{}
	for _, p := range pieces {
		if seen[p] {
			continue
		}
		seen[p] = true
		switch {
		case p.expression != "":
			out = w.collect(out, w.text(p.expression, s))
		case p.variable != "":
			out = w.collect(out, w.variable(p.variable, s))
		}
	}
	return w.distinct(out)
}

func (w *walk) variable(name string, s scope) []Source {
	key := s.key("$" + name)
	if sources, seen := w.done[key]; seen {
		return sources
	}
	initial := w.initial(name, s)
	w.done[key] = initial
	var out []Source
	replaced := false
	for _, a := range s.script.assignments[name] {
		out = w.collect(out, w.pieces(a.value, s))
		replaced = replaced || !a.conditional
	}
	if !replaced {
		out = w.collect(out, initial)
	}
	w.done[key] = w.distinct(out)
	return w.done[key]
}

func (w *walk) initial(name string, s scope) []Source {
	for i, env := range s.envs {
		if value, ok := env[name]; ok {
			return w.text(value, s.outer(i))
		}
	}
	if ref, ok := runnerVariables[name]; ok {
		return []Source{{Ref: ref, Conditions: []string{}}}
	}
	return nil
}

func under(conditions []string, sources []Source) []Source {
	if len(conditions) == 0 {
		return sources
	}
	out := make([]Source, len(sources))
	for i, s := range sources {
		out[i] = Source{Ref: s.Ref, Conditions: slices.Clone(conditions)}
		for _, c := range s.Conditions {
			if !slices.Contains(conditions, c) {
				out[i].Conditions = append(out[i].Conditions, c)
			}
		}
		if len(out[i].Conditions) > maxConditions {
			out[i].Conditions = []string{}
		}
	}
	return out
}

func (w *walk) collect(out, sources []Source) []Source {
	out = append(out, sources...)
	if len(out) > 4*maxSources {
		return w.distinct(out)
	}
	return out
}

func (w *walk) distinct(sources []Source) []Source {
	compare := func(a, b Source) int {
		return cmp.Or(strings.Compare(a.Ref, b.Ref), slices.Compare(a.Conditions, b.Conditions))
	}
	equal := func(a, b Source) bool { return compare(a, b) == 0 }
	out := slices.CompactFunc(slices.SortedFunc(slices.Values(sources), compare), equal)
	if len(out) <= maxConditionalSources {
		return out
	}
	for i := range out {
		out[i].Conditions = []string{}
	}
	out = slices.CompactFunc(out, equal)
	if len(out) > maxSources {
		w.stopped(fmt.Sprintf("it can take more than %d values", maxSources))
		return out[:maxSources]
	}
	return out
}
