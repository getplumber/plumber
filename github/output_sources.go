package github

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/internal/expr"
	"github.com/getplumber/plumber/internal/ir"
)

// GitHub reads the names of an expression in any case.
var (
	needsOutputRef = regexp.MustCompile(`(?i)^needs\.([a-z0-9_-]+)\.outputs\.([a-z0-9_-]+)$`)
	stepOutputRef  = regexp.MustCompile(`(?i)^steps\.([a-z0-9_-]+)\.outputs\.([a-z0-9_-]+)$`)
	envRef         = regexp.MustCompile(`(?i)^env\.([a-z0-9_]+)$`)
)

// runnerVariables are the variables the runner sets to a value the github
// context also holds.
var runnerVariables = map[string]string{
	"GITHUB_BASE_REF": "github.base_ref",
	"GITHUB_HEAD_REF": "github.head_ref",
	"GITHUB_REF":      "github.ref",
	"GITHUB_REF_NAME": "github.ref_name",
	"GITHUB_SHA":      "github.sha",
}

// maxConditionalSources is how many sources a value keeps with their
// conditions. Past it the conditions are dropped, which leaves one source
// per reference: jobs that read each other's outputs multiply them.
const maxConditionalSources = 64

// outputSources follows the values of one workflow file through its step
// and job outputs.
type outputSources struct {
	workflowEnv map[string]string
	// jobs are the file's jobs by id, as written.
	jobs map[string]map[string]any
	// steps are the run steps already read, by job and step id.
	steps map[string]*outputStep
}

// outputStep is a run step as ofStepOutput reads it.
type outputStep struct {
	script shellScript
	scope  valueScope
	ifs    []string
}

// valueScope is where a text is read: the job whose steps it names, the
// env blocks it sees, innermost first, and the run step whose script it is
// part of (nil outside one). id tells two scopes of one job apart.
type valueScope struct {
	job, id string
	envs    []map[string]string
	script  *shellScript
}

// outer is the scope a value of envs[i] is read in: an env block does not
// see itself.
func (s valueScope) outer(i int) valueScope {
	return valueScope{job: s.job, id: s.job, envs: s.envs[i+1:]}
}

// sourceWalk is one checkout's search. done holds the values already
// followed, nil for one in progress, so each is followed once.
type sourceWalk struct {
	outputSources
	done map[string][]ir.RefSource
}

func unresolvedSource() []ir.RefSource { return []ir.RefSource{{Ref: ir.UnresolvedSource}} }

// annotate sets RefSources on each checkout step of uses, the steps of
// job, whose ref reads a step or job output or an env variable.
func (s outputSources) annotate(job string, uses []ir.Action) {
	for i := range uses {
		if ir.ActionName(uses[i].Uses) != "actions/checkout" {
			continue
		}
		ref, ok := uses[i].With["ref"].(string)
		if !ok || !readsOutputOrEnv(ref) {
			continue
		}
		w := sourceWalk{outputSources: s, done: map[string][]ir.RefSource{}}
		scope := s.jobScope(job)
		scope.id += " checkout"
		scope.envs = append([]map[string]string{uses[i].Env}, scope.envs...)
		uses[i].RefSources = w.ofText(ref, scope)
	}
}

func (s outputSources) jobScope(job string) valueScope {
	return valueScope{job: job, id: job, envs: []map[string]string{normalizeGitHubEnv(s.jobs[job]["env"]), s.workflowEnv}}
}

func readsOutputOrEnv(text string) bool {
	for _, e := range expressionText.FindAllString(text, -1) {
		refs, _ := expr.ValueRefs(e)
		for _, r := range refs {
			if needsOutputRef.MatchString(r) || stepOutputRef.MatchString(r) || envRef.MatchString(r) {
				return true
			}
		}
	}
	return false
}

// once is follow's sources for key, followed the first time only. A value
// that leads back to itself gets again's sources there.
func (w sourceWalk) once(key string, again func() []ir.RefSource, follow func() []ir.RefSource) []ir.RefSource {
	if sources, seen := w.done[key]; seen {
		if sources == nil {
			return again()
		}
		return sources
	}
	w.done[key] = nil
	sources := follow()
	if sources == nil {
		sources = []ir.RefSource{}
	}
	w.done[key] = sources
	return sources
}

// ofText is the sources of every expression in text.
func (w sourceWalk) ofText(text string, scope valueScope) []ir.RefSource {
	var out []ir.RefSource
	for _, e := range expressionText.FindAllString(text, -1) {
		refs, complete := expr.ValueRefs(e)
		slices.Sort(refs)
		for _, r := range slices.Compact(refs) {
			out = append(out, w.once(scope.id+" "+r, unresolvedSource, func() []ir.RefSource { return w.ofRef(r, scope) })...)
		}
		if !complete {
			out = append(out, unresolvedSource()...)
		}
	}
	return distinctSources(out)
}

// ofRef is the sources of one reference, the reference itself when it is
// not an output or a variable this file sets.
func (w sourceWalk) ofRef(ref string, scope valueScope) []ir.RefSource {
	if m := needsOutputRef.FindStringSubmatch(ref); m != nil {
		if job, section, ok := foldedEntry(w.jobs, m[1]); ok {
			outputs, _ := ghCastStringMap(section["outputs"])
			if _, value, ok := foldedEntry(outputs, m[2]); ok {
				return under(ifOf(section), w.ofText(ghStringify(value), w.jobScope(job)))
			}
		}
	} else if m := stepOutputRef.FindStringSubmatch(ref); m != nil {
		if sources, ok := w.ofStepOutput(m[1], m[2], scope.job); ok {
			return sources
		}
	} else if m := envRef.FindStringSubmatch(ref); m != nil {
		for i, env := range scope.envs {
			if _, value, ok := foldedEntry(env, m[1]); ok {
				return w.ofText(value, scope.outer(i))
			}
		}
	}
	return []ir.RefSource{{Ref: ref}}
}

// ofStepOutput is the sources of what the run step id of job writes to
// $GITHUB_OUTPUT under name, and of the lines that can set any output. ok
// is false when nothing is written under name.
func (w sourceWalk) ofStepOutput(id, name, job string) (sources []ir.RefSource, ok bool) {
	step := w.readStep(id, job)
	if step == nil {
		return nil, false
	}
	for _, o := range step.script.outputs {
		named := strings.EqualFold(o.name, name)
		if named || o.name == "" {
			ok = ok || named
			sources = append(sources, w.ofPieces(o.value, step.scope)...)
		}
	}
	return under(step.ifs, distinctSources(sources)), ok
}

func (s outputSources) readStep(id, job string) *outputStep {
	key := job + " " + strings.ToLower(id)
	if step, read := s.steps[key]; read {
		return step
	}
	var found *outputStep
	steps, _ := s.jobs[job]["steps"].([]any)
	for _, raw := range steps {
		section, _ := ghCastStringMap(raw)
		if stepID, _ := section["id"].(string); !strings.EqualFold(stepID, id) {
			continue
		}
		if run, _ := section["run"].(string); run != "" {
			found = &outputStep{script: parseShellScript(run), ifs: ifOf(section)}
			found.scope = s.jobScope(job)
			found.scope.id = key + " step"
			found.scope.envs = append([]map[string]string{normalizeGitHubEnv(section["env"])}, found.scope.envs...)
			found.scope.script = &found.script
		}
		break
	}
	s.steps[key] = found
	return found
}

// ofPieces is the sources of a text a script builds.
func (w sourceWalk) ofPieces(pieces []shellPiece, scope valueScope) []ir.RefSource {
	var out []ir.RefSource
	seen := map[shellPiece]bool{}
	for _, p := range pieces {
		if p.literal != "" || seen[p] {
			continue
		}
		seen[p] = true
		switch {
		case p.expression != "":
			out = append(out, w.ofText(p.expression, scope)...)
		case p.variable != "":
			out = append(out, w.ofVariable(p.variable, scope)...)
		default:
			out = append(out, unresolvedSource()...)
		}
	}
	return distinctSources(out)
}

// ofVariable is the sources of a shell variable: every value the script
// gives it, and the one it starts with unless the script always replaces
// it. A value built from the variable itself holds the one it starts with.
func (w sourceWalk) ofVariable(name string, scope valueScope) []ir.RefSource {
	initial := func() []ir.RefSource { return w.ofInitialVariable(name, scope) }
	return w.once(scope.id+" $"+name, initial, func() []ir.RefSource {
		assignments := scope.script.assignments[name]
		var out []ir.RefSource
		for _, a := range assignments {
			out = append(out, w.ofPieces(a.value, scope)...)
		}
		if !slices.ContainsFunc(assignments, func(a shellAssignment) bool { return !a.conditional }) {
			out = append(out, initial()...)
		}
		return distinctSources(out)
	})
}

// ofInitialVariable is the sources of the value a variable has when the
// script starts.
func (w sourceWalk) ofInitialVariable(name string, scope valueScope) []ir.RefSource {
	for i, env := range scope.envs {
		if value, ok := env[name]; ok {
			return w.ofText(value, scope.outer(i))
		}
	}
	if ref, ok := runnerVariables[name]; ok {
		return []ir.RefSource{{Ref: ref}}
	}
	if len(scope.script.assignments[name]) > 0 {
		return nil // unset, so empty
	}
	return unresolvedSource()
}

// foldedEntry is the entry of m whose key is name in any case.
func foldedEntry[V any](m map[string]V, name string) (key string, value V, ok bool) {
	if v, exact := m[name]; exact {
		return name, v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return k, v, true
		}
	}
	return "", value, false
}

// ifOf is the `if:` of section, a job or a step.
func ifOf(section map[string]any) []string {
	if cond, ok := section["if"]; ok {
		return []string{ghStringify(cond)}
	}
	return nil
}

// under is sources with conditions put before their own.
func under(conditions []string, sources []ir.RefSource) []ir.RefSource {
	if len(conditions) == 0 {
		return sources
	}
	out := make([]ir.RefSource, len(sources))
	for i, s := range sources {
		out[i] = ir.RefSource{Ref: s.Ref, Conditions: slices.Concat(conditions, s.Conditions)}
	}
	return out
}

// distinctSources sorts sources and drops the repeated ones.
func distinctSources(sources []ir.RefSource) []ir.RefSource {
	compare := func(a, b ir.RefSource) int {
		return cmp.Or(strings.Compare(a.Ref, b.Ref), slices.Compare(a.Conditions, b.Conditions))
	}
	equal := func(a, b ir.RefSource) bool { return compare(a, b) == 0 }
	out := slices.Clone(sources)
	slices.SortFunc(out, compare)
	out = slices.CompactFunc(out, equal)
	if len(out) <= maxConditionalSources {
		return out
	}
	for i := range out {
		out[i].Conditions = nil
	}
	return slices.CompactFunc(out, equal)
}
