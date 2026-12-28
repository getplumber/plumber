package pipeline

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/capability"
)

var tokenScopes = []string{
	"actions", "attestations", "checks", "contents", "deployments", "discussions", "id-token", "issues", "models",
	"packages", "pages", "pull-requests", "repository-projects", "security-events", "statuses",
}

type subjects struct {
	Images      []string `json:"images,omitempty"`
	Actions     []string `json:"github_actions,omitempty"`
	Permissions []string `json:"github_permissions,omitempty"`
	Expressions []string `json:"github_expressions,omitempty"`
	Commands    []string `json:"commands,omitempty"`
}

type subjectReader struct {
	calls   *document.Calls
	scripts map[string]capability.Script
	refs    map[string][]string
	env     map[*model.Workflow][]string
	text    document.Budget
}

func newSubjectReader(doc *document.Document) *subjectReader {
	return &subjectReader{calls: doc.Calls(), scripts: map[string]capability.Script{}, refs: map[string][]string{}, env: map[*model.Workflow][]string{}, text: document.Budget{}}
}

func (r *subjectReader) of(w *model.Workflow, job model.Job) subjects {
	j := jobSubjects{file: w.Plumber.Path, reader: r, seen: map[subject]bool{}, scripts: map[string]bool{}}
	j.permissions(job.Permissions)
	j.condition(job.If)
	j.references(r.workflowEnv(w))
	j.values(job.Env, job.Outputs)
	containers := job.Services
	if job.Container != nil {
		containers = slices.Concat([]model.Container{*job.Container}, containers)
		for _, ref := range job.Container.References() {
			j.add(&j.out.Images, container.RepositoryKey(ref))
		}
	}
	for _, c := range containers {
		j.values(c.Env, c.Credentials)
	}
	walk := r.calls.Walk()
	for _, step := range job.Steps {
		if !j.step(step) {
			return j.out
		}
		walk.Follow(step, w.Plumber.Reference, nil)
	}
	for call := range walk.All() {
		j.image(call.Action.Runs.Image)
		for _, step := range call.Steps() {
			if !j.step(step) {
				return j.out
			}
			walk.Follow(step, call.Action.Plumber.Reference, call)
		}
	}
	return j.out
}

func (r *subjectReader) script(text string) capability.Script {
	script, ok := r.scripts[text]
	if !ok {
		script = capability.Read(text)
		if strings.Contains(text, "${{") {
			parsed := capability.Read(expression.ReplaceAll(text, func(string) string { return "$EXPRESSION" }))
			script.Commands = append(script.Commands, parsed.Commands...)
			script.Images = append(script.Images, parsed.Images...)
		}
		r.scripts[text] = script
	}
	return script
}

func (r *subjectReader) references(text string) []string {
	if !strings.Contains(text, "${{") {
		return nil
	}
	refs, ok := r.refs[text]
	if !ok {
		refs = distinct(expression.References(text))
		r.refs[text] = refs
	}
	return refs
}

func (r *subjectReader) workflowEnv(w *model.Workflow) []string {
	refs, ok := r.env[w]
	if !ok {
		for _, name := range slices.Sorted(maps.Keys(w.Env)) {
			refs = append(refs, r.references(w.Env[name].Value)...)
		}
		refs = distinct(refs)
		r.env[w] = refs
	}
	return refs
}

func distinct(refs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, ref := range refs {
		if ref = strings.ToLower(ref); !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	return out
}

type subject struct {
	field *[]string
	text  string
}

type jobSubjects struct {
	file    string
	reader  *subjectReader
	seen    map[subject]bool
	scripts map[string]bool
	out     subjects
}

func (j *jobSubjects) add(field *[]string, texts ...string) {
	for _, text := range texts {
		key := subject{field, text}
		if text == "" || j.seen[key] {
			continue
		}
		if !j.reader.text.Spend(j.file, text) {
			return
		}
		j.seen[key] = true
		*field = append(*field, text)
	}
}

func (j *jobSubjects) step(step model.Step) bool {
	if !j.reader.text.Spend(j.file, "") {
		return false
	}
	j.image(step.Uses)
	if !strings.HasPrefix(step.Uses, model.DockerPrefix) {
		location, _, _ := strings.CutLast(step.Uses, "@")
		j.add(&j.out.Actions, strings.ToLower(location))
	}
	j.condition(step.If)
	j.values(step.Env, step.With)
	j.run(step.Run.Value)
	return true
}

func (j *jobSubjects) image(ref string) {
	if image, ok := strings.CutPrefix(ref, model.DockerPrefix); ok {
		j.add(&j.out.Images, container.RepositoryKey(image))
	}
}

func (j *jobSubjects) run(text string) {
	if text == "" || j.scripts[text] {
		return
	}
	j.scripts[text] = true
	j.references(j.reader.references(text))
	script := j.reader.script(text)
	j.add(&j.out.Commands, script.Commands...)
	for _, ref := range script.Images {
		j.add(&j.out.Images, container.RepositoryKey(ref))
	}
}

func (j *jobSubjects) values(groups ...map[string]model.Scalar) {
	for _, group := range groups {
		for _, name := range slices.Sorted(maps.Keys(group)) {
			if !j.reader.text.Spend(j.file, "") {
				return
			}
			j.references(j.reader.references(group[name].Value))
		}
	}
}

func (j *jobSubjects) references(refs []string) {
	j.add(&j.out.Expressions, refs...)
}

func (j *jobSubjects) condition(text string) {
	if text != "" && !strings.Contains(text, "${{") {
		text = "${{ " + text + " }}"
	}
	j.references(j.reader.references(text))
}

func (j *jobSubjects) permissions(p *model.Permissions) {
	if p == nil {
		return
	}
	switch granted := p.Value.(type) {
	case string:
		level, all := strings.CutSuffix(granted, "-all")
		if !all {
			return
		}
		for _, scope := range tokenScopes {
			if scope != "id-token" || level == "write" {
				j.add(&j.out.Permissions, scope+":"+level)
			}
		}
	case map[string]string:
		for _, scope := range slices.Sorted(maps.Keys(granted)) {
			j.add(&j.out.Permissions, scope+":"+granted[scope])
		}
	}
}
