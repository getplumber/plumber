// Package dataflow finds where a value of a workflow comes from, through step outputs, job outputs and env.
package dataflow

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

const (
	maxConditionalSources = 64
	maxSources            = 256
	maxConditions         = 16
	maxWork               = 10_000_000
	returnedWork          = 500
)

var runnerVariables = map[string]string{
	"GITHUB_BASE_REF": "github.base_ref",
	"GITHUB_HEAD_REF": "github.head_ref",
	"GITHUB_REF":      "github.ref",
	"GITHUB_REF_NAME": "github.ref_name",
	"GITHUB_SHA":      "github.sha",
}

var nestedObjects = []string{"*", "author", "check_suite", "commit", "committer", "head", "head_commit", "head_repository", "repo"}

type Source struct {
	Ref        string          `json:"ref"`
	Conditions []string        `json:"conditions"`
	Transforms Transforms      `json:"transforms"`
	Via        []finding.Place `json:"via,omitempty"`
	Events     []string        `json:"events"`
}

type Tracer struct {
	workflow *model.Workflow
	calls    *callGraph
	steps    map[string]*step
	work     int
}

type step struct {
	scope scope
	ifs   []string
}

func New(w *model.Workflow) *Tracer {
	return &Tracer{workflow: w, steps: map[string]*step{}}
}

func (t *Tracer) Sources(text string, job model.Job, s model.Step) (sources []Source, limit string) {
	w := t.walk()
	sources = w.returned(w.text(text, t.job(job).inner("with", s.Env)), job, s)
	return sources, w.limit
}

type scope struct {
	id     string
	job    model.Job
	envs   []map[string]model.Scalar
	script script
	before int
}

func (t *Tracer) job(job model.Job) scope {
	return scope{id: job.ID, job: job, envs: []map[string]model.Scalar{job.Env, t.workflow.Env}}
}

func (s scope) inner(id string, env map[string]model.Scalar) scope {
	s.id += " " + id
	s.envs = append([]map[string]model.Scalar{env}, s.envs...)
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

func (t *Tracer) walk() *walk {
	return &walk{Tracer: t, done: map[string][]Source{}}
}

func (w *walk) returned(sources []Source, job model.Job, s model.Step) []Source {
	path, ifs := w.workflow.Plumber.Path, model.Conditions(job.If, s.If)
	w.work += len(strings.Join(ifs, ""))
	sources = w.calls.reaching(path, ifs, w.calls.startedBy(path, ifs, sources))
	for _, s := range sources {
		w.work += returnedWork + len(s.Ref)
		for _, c := range s.Conditions {
			w.work += len(c)
		}
	}
	return sources
}

func (w *walk) exhausted(work int) bool {
	if w.work > maxWork {
		w.stopped("the file has too many values to follow")
		return true
	}
	w.work += work
	return false
}

func (w *walk) stopped(limit string) {
	w.limit = cmp.Or(w.limit, limit)
}

func (w *walk) text(text string, s scope) []Source {
	if w.exhausted(len(text)) {
		return nil
	}
	var out []Source
	all := expression.All(text)
	whole := len(all) == 1 && strings.TrimSpace(text) == all[0]
	for _, e := range all {
		values, complete := expression.Values(e)
		if !complete {
			w.stopped(fmt.Sprintf("an expression is nested more than %d levels deep", expression.MaxDepth))
		}
		for _, v := range values {
			if strings.EqualFold(v.Ref, "inputs") && (v.InJSON || v.Decoded) {
				v.Ref = "inputs." + everyInput
			}
			key := s.key(v.Ref + " " + v.Member)
			if _, seen := w.done[key]; !seen {
				w.done[key] = nil
				w.done[key] = w.reference(v.Ref, v.Member, s)
			}
			var set, unset Transforms
			switch {
			case v.InJSON:
				set = InJSON | JSONLiteral
			case v.Decoded:
				unset = InJSON | JSONLiteral
			}
			if v.Wrapped || !whole {
				set, unset = set&^JSONLiteral, unset|JSONLiteral
			}
			out = w.collect(out, marked(decoded(w.done[key], v.Path), set, unset))
		}
	}
	return w.distinct(out)
}

func decoded(sources []Source, path string) []Source {
	if path == "" {
		return sources
	}
	out := slices.Clone(sources)
	for i, s := range out {
		switch {
		case path == ".*" && strings.HasSuffix(s.Ref, path):
		case s.Transforms&JSONLiteral != 0 && isEventObject(s.Ref):
			out[i].Ref += path
		case s.Transforms&InJSON != 0:
			out[i].Transforms |= Extracted
		}
	}
	return out
}

func isEventObject(ref string) bool {
	parts := strings.Split(strings.ToLower(ref), ".")
	if parts[0] != "github" || len(parts) > 1 && parts[1] != "event" {
		return false
	}
	return len(parts) <= 3 || slices.Contains(nestedObjects, parts[len(parts)-1])
}

func (w *walk) reference(ref, member string, s scope) []Source {
	parts := strings.Split(ref, ".")
	switch context := strings.ToLower(parts[0]); {
	case context == "env" && len(parts) == 2:
		for i, env := range s.envs {
			w.work += len(env)
			if value, ok := model.Lookup(env, parts[1]); ok {
				return w.text(value.Value, s.outer(i))
			}
		}
	case context == "inputs" && len(parts) == 2:
		if r, sent := w.calls.input(w.workflow.Plumber.Path, parts[1], member); sent {
			w.stopped(r.limit)
			return r.sources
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
	w.work += len(job.Outputs)
	value, ok := model.Lookup(job.Outputs, name)
	if !ok {
		return nil, false
	}
	return w.under(model.Conditions(job.If), w.text(value.Value, w.job(job))), true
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
	return w.under(s.ifs, w.distinct(sources)), ok
}

func (t *Tracer) step(id string, job model.Job) *step {
	key := job.ID + " " + strings.ToLower(id)
	if s, read := t.steps[key]; read {
		return s
	}
	var found *step
	i := slices.IndexFunc(job.Steps, func(s model.Step) bool { return s.ID != "" && strings.EqualFold(s.ID, id) })
	if i >= 0 && job.Steps[i].Run.Value != "" {
		s := job.Steps[i]
		found = &step{scope: t.job(job).inner("step "+key, s.Env), ifs: model.Conditions(s.If)}
		found.scope.script = parseScript(s.Run.Value)
		t.work += found.scope.script.work
	}
	t.steps[key] = found
	return found
}

func (w *walk) pieces(pieces []piece, s scope) []Source {
	if w.exhausted(len(pieces)) {
		return nil
	}
	var out []Source
	seen := map[piece]bool{}
	for _, p := range pieces {
		if seen[p] {
			continue
		}
		seen[p] = true
		switch {
		case p.expression != "":
			out = w.collect(out, marked(w.text(p.expression, s), p.transforms, 0))
		case p.variable != "":
			out = w.collect(out, marked(w.variable(p.variable, s), p.transforms, 0))
		}
	}
	return w.distinct(marked(out, 0, JSONLiteral))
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
		replaced = replaced || !a.conditional && (s.before == 0 || a.position < s.before)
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
			return w.text(value.Value, s.outer(i))
		}
	}
	if ref, ok := runnerVariables[name]; ok {
		return []Source{{Ref: ref, Conditions: []string{}}}
	}
	return nil
}

func marked(sources []Source, set, unset Transforms) []Source {
	if set|unset == 0 {
		return sources
	}
	out := slices.Clone(sources)
	for i := range out {
		out[i].Transforms = out[i].Transforms&^unset | set
	}
	return out
}

func (w *walk) under(conditions []string, sources []Source) []Source {
	return under(conditions, w.calls.reaching(w.workflow.Plumber.Path, conditions, sources))
}

func under(conditions []string, sources []Source) []Source {
	if len(conditions) == 0 {
		return sources
	}
	out := make([]Source, len(sources))
	for i, s := range sources {
		out[i] = s
		out[i].Conditions = slices.Clone(conditions)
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
	if w.exhausted(len(sources)) {
		return out
	}
	out = append(out, sources...)
	if len(out) > 4*maxSources {
		return w.distinct(out)
	}
	return out
}

func (w *walk) distinct(sources []Source) []Source {
	compare := func(a, b Source) int {
		return cmp.Or(
			strings.Compare(a.Ref, b.Ref), slices.Compare(a.Conditions, b.Conditions),
			cmp.Compare(a.Transforms, b.Transforms), slices.Compare(a.Events, b.Events), slices.CompareFunc(a.Via, b.Via, finding.Place.Compare),
		)
	}
	equal := func(a, b Source) bool { return compare(a, b) == 0 }
	out := slices.CompactFunc(slices.SortedFunc(slices.Values(sources), compare), equal)
	if len(out) <= maxConditionalSources {
		return out
	}
	ofRef := map[string]int{}
	for _, s := range out {
		ofRef[s.Ref]++
	}
	for _, most := range []int{maxConditionalSources, 0} {
		for i, s := range out {
			if ofRef[s.Ref] > most {
				out[i].Conditions, out[i].Via = []string{}, nil
			}
		}
		slices.SortFunc(out, compare)
		if out = slices.CompactFunc(out, equal); len(out) <= maxSources {
			return out
		}
	}
	w.stopped(fmt.Sprintf("it can take more than %d values", maxSources))
	return out[:maxSources]
}
