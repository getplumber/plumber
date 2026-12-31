package document

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

const (
	EverySecret = "*"
	everyScope  = "*"

	maxCallDepth = 10
	maxPlaces    = 20_000
)

var (
	runsAnyway = regexp.MustCompile(`(?i)\b(always|failure|cancelled)\s*\(`)
	statusCall = regexp.MustCompile(`(?i)\b(always|success|failure|cancelled)\s*\(\s*\)`)
	anyResult  = regexp.MustCompile(`(?i)\bcontains\s*\(\s*needs\.\*\.result\s*,\s*'(\w+)'\s*\)`)
)

type JobRun struct {
	Started      *model.Workflow
	Workflow     *model.Workflow
	Job          model.Job
	Conditions   []string
	Environments []Environment
	Secrets      []Secret
	Permissions  []Permission
	Places       []Place
	CacheMode    CacheMode
}

type CacheMode struct {
	Value string
	File  string
	Job   string
}

type Environment struct {
	Name   string
	Unread string
	File   string
	Line   int

	Conditions []string
}

type Place struct {
	File       string
	Job        string
	Steps      []model.Step
	Conditions []string

	calls  []finding.Place
	caller *Place
	step   int
}

type PlacedStep struct {
	model.Step

	File  string
	Index int
	Until int
	Later []Range
}

type Range struct {
	From int `json:"from"`
	To   int `json:"to"`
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
	if i := p.index(line); i >= 0 && !p.shared(i) {
		return append(conditions, model.Conditions(p.Steps[i].If)...)
	}
	return conditions
}

func (p Place) StepAt(line int) (step PlacedStep, next []PlacedStep, found bool) {
	i := p.index(line)
	if i < 0 {
		return PlacedStep{}, nil, false
	}
	step, next = p.After(i)
	return step, next, true
}

func (p Place) shared(i int) bool {
	line := p.Steps[i].Plumber.FirstLine()
	return slices.ContainsFunc(p.Steps[i+1:], func(s model.Step) bool { return s.Plumber.FirstLine() == line })
}

func (p Place) index(line int) int {
	found := -1
	for i, s := range p.Steps {
		if s.Plumber.FirstLine() <= line && (found < 0 || s.Plumber.FirstLine() > p.Steps[found].Plumber.FirstLine()) {
			found = i
		}
	}
	return found
}

func (p Place) Call() (step model.Step, called bool) {
	if p.caller == nil {
		return model.Step{}, false
	}
	return p.caller.Steps[p.step], true
}

func (p Place) GoesThrough(via []finding.Place) bool {
	from := len(p.calls) - len(via)
	return from >= 0 && slices.Equal(via, p.calls[from:])
}

func (p Place) Followed(i int) bool {
	return i+1 < len(p.Steps) || len(p.beside(i)) > 0 || p.caller != nil && p.caller.Followed(p.step)
}

func (p Place) beside(i int) []model.Step {
	var out []model.Step
	for j, s := range p.Steps[:i] {
		if j+s.Plumber.RunsBeside >= i {
			out = append(out, s)
		}
	}
	return out
}

func (p Place) After(i int) (step PlacedStep, next []PlacedStep) {
	steps, first := p.inOrder()
	step = steps[first+i]
	for _, s := range steps {
		if s.Index != step.Index && !s.endsBefore(step) {
			next = append(next, s)
		}
	}
	return step, next
}

func (s PlacedStep) endsBefore(next PlacedStep) bool {
	return s.Until < next.Index && !slices.ContainsFunc(s.Later, func(r Range) bool { return r.From <= next.Index && next.Index <= r.To })
}

func (p Place) Placed(i int) PlacedStep {
	s := p.Steps[i]
	return PlacedStep{Step: s, File: p.File, Index: i, Until: i + s.Plumber.RunsBeside}
}

func (p Place) inOrder() (steps []PlacedStep, first int) {
	own := make([]PlacedStep, len(p.Steps))
	for i := range p.Steps {
		own[i] = p.Placed(i)
	}
	if p.caller == nil {
		return own, 0
	}
	outer, first := p.caller.inOrder()
	first += p.step
	added := len(own) - 1
	for i := range outer {
		outer[i] = outer[i].around(first, added)
	}
	call := outer[first]
	if call.Until > first+added {
		call.Later = append(call.Later, Range{From: first + added + 1, To: call.Until})
	}
	for i := range own {
		own[i].Index += first
		own[i].Until += first
		own[i].Later = call.Later
		own[i].Plumber.Canceled = own[i].Plumber.Canceled || call.Plumber.Canceled
	}
	return slices.Concat(outer[:first], own, outer[first+1:]), first
}

func (s PlacedStep) around(call, added int) PlacedStep {
	start := func(i int) int {
		if i > call {
			return i + added
		}
		return i
	}
	end := func(i int) int {
		if i >= call {
			return i + added
		}
		return i
	}
	s.Index, s.Until = start(s.Index), end(s.Until)
	later := make([]Range, len(s.Later))
	for i, r := range s.Later {
		later[i] = Range{From: start(r.From), To: end(r.To)}
	}
	s.Later = later
	return s
}

func (d *Document) JobRuns() []JobRun {
	d.findJobRunsOnce()
	return d.jobRuns
}

func (d *Document) CallingJobs() []JobRun {
	d.findJobRunsOnce()
	return d.callingJobs
}

func (d *Document) findJobRunsOnce() {
	d.jobRunsOnce.Do(func() { d.jobRuns, d.callingJobs = d.findJobRuns() })
}

func (d *Document) findJobRuns() (found, calls []JobRun) {
	f := jobRunFinder{workflows: d.WorkflowsByKey(), actions: d.actionsByKey(), left: maxPlaces}
	for _, w := range d.Workflows {
		if len(w.StartEvents()) > 0 {
			f.workflow(w, caller{started: w, passes: func(name string) []string { return []string{name} }})
		}
	}
	if f.left < 0 {
		d.Degraded.NotRead("the jobs of the workflows", "they run too many actions")
	}
	return f.found, f.calls
}

type jobRunFinder struct {
	workflows map[string]*model.Workflow
	actions   map[string]*model.Action
	found     []JobRun
	calls     []JobRun
	left      int
}

type caller struct {
	started      *model.Workflow
	conditions   []string
	environments []Environment
	passes       func(name string) []string
	permissions  []Permission
	limited      bool
	cacheMode    CacheMode
	calls        []finding.Place
}

func (f *jobRunFinder) workflow(w *model.Workflow, from caller) {
	for _, job := range w.Jobs {
		f.left--
		if f.left < 0 {
			return
		}
		permissions, limited := granted(w, job, from)
		cache := from.cacheMode
		if mode := cmp.Or(job.CacheMode, w.CacheMode); mode != nil {
			cache = CacheMode{Value: mode.Value, File: w.Plumber.Path, Job: job.ID}
		}
		conditions, environments := f.waits(w, job)
		conditions, environments = slices.Concat(from.conditions, conditions), slices.Concat(from.environments, environments)
		run := JobRun{
			Started: from.started, Workflow: w, Job: job, Conditions: conditions, Environments: environments,
			Secrets: secretsOf(w, job, from.passes), Permissions: permissions,
			CacheMode: cache,
			Places:    []Place{{File: w.Plumber.Path, Job: job.ID, Steps: job.Steps, calls: from.calls}},
		}
		if ref, ok := model.WorkflowReference(job.Uses, w.Plumber.Reference); ok {
			f.calls = append(f.calls, run)
			if called := f.workflows[ref.Key()]; called != nil && len(from.calls) < maxCallDepth {
				f.workflow(called, caller{
					started: from.started, conditions: conditions, environments: environments, passes: passedSecrets(job.Secrets, from.passes),
					permissions: permissions, limited: limited, cacheMode: cache,
					calls: append(slices.Clone(from.calls), finding.Place{File: w.Plumber.Path, Line: job.Plumber.UsesLine}),
				})
			}
			continue
		}
		f.places(&run, run.Places[0], w.Plumber.Reference, nil)
		f.found = append(f.found, run)
	}
}

type gate struct {
	conditions   bool
	environments bool
}

type waiting struct {
	workflows    map[string]*model.Workflow
	seen         map[*model.Workflow]map[string]gate
	conditions   []string
	environments []Environment
}

func (f *jobRunFinder) waits(w *model.Workflow, job model.Job) ([]string, []Environment) {
	q := waiting{workflows: f.workflows, seen: map[*model.Workflow]map[string]gate{}}
	own := job
	own.Uses = ""
	q.visit(w, own, nil, gate{conditions: true, environments: true})
	q.follow(w, job)
	return q.conditions, q.environments
}

func (q *waiting) follow(w *model.Workflow, job model.Job) {
	if !runsAnyway.MatchString(job.If) {
		q.needed(w, job, gate{conditions: true, environments: true})
		return
	}
	if expression.Excludes(withStatus(job.If, "failure", false), nil) {
		q.needed(w, job, gate{environments: true})
	}
	for _, other := range w.Jobs {
		if !slices.Contains(job.Needs, other.ID) {
			continue
		}
		alone := len(job.Needs) == 1
		holds := gate{conditions: stopsWhen(job.If, other, "skipped", alone), environments: stopsWhen(job.If, other, "failure", alone)}
		if q.visit(w, other, nil, holds) && holds.conditions {
			q.follow(w, other)
		}
	}
}

func (q *waiting) needed(w *model.Workflow, job model.Job, holds gate) {
	for _, other := range w.Jobs {
		if slices.Contains(job.Needs, other.ID) && q.visit(w, other, nil, holds) {
			q.needed(w, other, holds)
		}
	}
}

func stopsWhen(condition string, needed model.Job, result string, alone bool) bool {
	condition = withStatus(condition, result, alone && len(needed.Needs) == 0)
	condition = anyResult.ReplaceAllStringFunc(condition, func(call string) string {
		if strings.EqualFold(anyResult.FindStringSubmatch(call)[1], result) {
			return "true"
		}
		if alone {
			return "false"
		}
		return call
	})
	return expression.Excludes(condition, map[string]string{"needs." + strings.ToLower(needed.ID) + ".result": result})
}

func withStatus(condition, result string, alone bool) string {
	return statusCall.ReplaceAllStringFunc(condition, func(call string) string {
		name := strings.ToLower(statusCall.FindStringSubmatch(call)[1])
		if name == "failure" && result != name && !alone {
			return call
		}
		return strconv.FormatBool(name == "always" || name == result)
	})
}

func (q *waiting) visit(w *model.Workflow, job model.Job, outer []string, holds gate) bool {
	if q.seen[w] == nil {
		q.seen[w] = map[string]gate{}
	}
	seen := q.seen[w][job.ID]
	added := gate{conditions: holds.conditions && !seen.conditions, environments: holds.environments && !seen.environments}
	if added == (gate{}) {
		return false
	}
	q.seen[w][job.ID] = gate{conditions: holds.conditions || seen.conditions, environments: holds.environments || seen.environments}
	own := model.Conditions(job.If)
	if added.conditions {
		q.conditions = append(q.conditions, own...)
	}
	outer = slices.Concat(outer, own)
	if added.environments && job.Environment.Value != "" {
		q.environments = append(q.environments, Environment{Name: job.Environment.Value, File: w.Plumber.Path, Line: job.Environment.Line, Conditions: outer})
	}
	if job.Uses != "" {
		q.called(w, job, outer, added)
	}
	return true
}

func (q *waiting) called(w *model.Workflow, job model.Job, outer []string, holds gate) {
	ref, _ := model.WorkflowReference(job.Uses, w.Plumber.Reference)
	called := q.workflows[ref.Key()]
	if called == nil {
		if holds.environments {
			q.environments = append(q.environments, Environment{Unread: job.Uses, File: w.Plumber.Path, Line: job.Plumber.Line, Conditions: outer})
		}
		return
	}
	holds.conditions = holds.conditions && len(called.Jobs) == 1
	for _, inner := range called.Jobs {
		q.visit(called, inner, outer, holds)
	}
}

func (f *jobRunFinder) places(run *JobRun, in Place, from model.Reference, inside []*model.Action) {
	for i, s := range in.Steps {
		ref, ok := model.ActionReference(s.Uses, from)
		a := f.actions[ref.Key()]
		if !ok || a == nil || len(inside) == maxCallDepth || slices.Contains(inside, a) {
			continue
		}
		f.left--
		if f.left < 0 {
			return
		}
		place := Place{
			File: a.Plumber.Path, Steps: a.Runs.Steps,
			Conditions: slices.Concat(in.Conditions, model.Conditions(s.If)), caller: &in, step: i,
			calls: append(slices.Clone(in.calls), finding.Place{File: in.File, Line: s.Plumber.Line}),
		}
		run.Places = append(run.Places, place)
		f.places(run, place, a.Plumber.Reference, append(slices.Clone(inside), a))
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
	var groups []map[string]model.Scalar
	if job.Uses == "" {
		groups = append(groups, w.Env, job.Env)
	}
	for _, s := range job.Steps {
		add(s.Run)
		groups = append(groups, s.Env, s.With)
	}
	for _, c := range job.Containers() {
		groups = append(groups, c.Env, c.Credentials)
	}
	if job.Secrets != nil {
		groups = append(groups, job.Secrets.Named)
		if job.Secrets.Inherit.Value != "" {
			for _, name := range passes(EverySecret) {
				lines[name] = job.Secrets.Inherit.Line
			}
		}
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
	p := cmp.Or(job.Permissions, w.Permissions)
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
