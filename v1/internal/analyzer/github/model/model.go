// Package model parses workflows, actions and the settings of a GitHub repository.
package model

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const WorkflowsDir = ".github/workflows"

type Workflow struct {
	Name        string            `json:"name,omitempty"`
	On          On                `json:"on,omitempty"`
	Permissions *Permissions      `json:"permissions,omitempty"`
	Env         map[string]Scalar `json:"env,omitempty"`
	CacheMode   *CacheMode        `json:"cache-mode,omitempty"`
	Defaults    Defaults          `json:"defaults,omitzero"`
	Jobs        []Job             `json:"jobs"`

	Plumber File `json:"-"`
}

type Job struct {
	ID              string            `json:"id"`
	If              string            `json:"if,omitempty"`
	Uses            string            `json:"uses,omitempty"`
	Permissions     *Permissions      `json:"permissions,omitempty"`
	Needs           []string          `json:"needs,omitempty"`
	Environment     Scalar            `json:"environment,omitzero"`
	Env             map[string]Scalar `json:"env,omitempty"`
	Outputs         map[string]Scalar `json:"outputs,omitempty"`
	CacheMode       *CacheMode        `json:"cache-mode,omitempty"`
	Defaults        Defaults          `json:"defaults,omitzero"`
	ContinueOnError Scalar            `json:"continue-on-error,omitzero"`
	RunsOn          *RunsOn           `json:"runs-on,omitempty"`
	Container       *Container        `json:"container,omitempty"`
	Services        []Container       `json:"services,omitempty"`
	Steps           []Step            `json:"steps,omitempty"`
	With            map[string]Scalar `json:"with,omitempty"`
	Secrets         *Secrets          `json:"secrets,omitempty"`

	Plumber JobFacts `json:"-"`
}

type Defaults struct {
	Run RunDefaults `json:"run,omitzero"`
}

type RunDefaults struct {
	WorkingDirectory string `json:"working-directory,omitempty"`
}

type Container struct {
	Image       string            `json:"image"`
	Env         map[string]Scalar `json:"env,omitempty"`
	Credentials map[string]Scalar `json:"credentials,omitempty"`

	Plumber ContainerFacts `json:"-"`
}

func (j Job) Containers() []Container {
	if j.Container == nil {
		return j.Services
	}
	return slices.Concat([]Container{*j.Container}, j.Services)
}

func (c Container) References() []string {
	if len(c.Plumber.Resolved) > 0 {
		return c.Plumber.Resolved
	}
	if c.Image == "" {
		return nil
	}
	return []string{c.Image}
}

type Step struct {
	ID   string            `json:"id,omitempty"`
	If   string            `json:"if,omitempty"`
	Uses string            `json:"uses,omitempty"`
	With map[string]Scalar `json:"with,omitempty"`
	Run  Scalar            `json:"run,omitzero"`
	Env  map[string]Scalar `json:"env,omitempty"`

	WorkingDirectory string `json:"working-directory,omitempty"`

	Plumber StepFacts `json:"-"`
}

func (w *Workflow) StartEvents() []string {
	return slices.DeleteFunc(w.On.Events(), func(e string) bool { return e == "workflow_call" })
}

func (s Step) UsesAction(name string) bool {
	ref, ok := ActionReference(s.Uses, Reference{})
	return ok && FoldName(ref.Name()) == name
}

func (s Step) Script() (script Scalar, isJavaScript bool) {
	if !s.UsesAction(githubScriptAction) {
		return s.Run, false
	}
	script, _ = Lookup(s.With, "script")
	return script, true
}

func Conditions(ifs ...string) []string {
	return slices.DeleteFunc(append([]string{}, ifs...), func(s string) bool { return s == "" })
}

func Parse(path string, data []byte) (*Workflow, error) {
	w := &Workflow{Plumber: File{Path: path}, Jobs: []Job{}}
	root, err := w.Plumber.decode(data)
	if err != nil {
		return nil, err
	}
	if root == nil || yamldoc.IsNull(root) {
		return w, nil
	}
	if problem := validate(root); problem != nil {
		return nil, errors.New(problem.String())
	}
	w.Name = scalar(yamldoc.Value(root, "name"))
	w.On = on(yamldoc.Value(root, "on"))
	w.Permissions = permissions(root)
	w.Env = scalars(yamldoc.Value(root, "env"))
	w.CacheMode = cacheMode(root)
	w.Defaults = defaults(root)
	jobs := yamldoc.Value(root, "jobs")
	if jobs == nil {
		return w, nil
	}
	labels := labelLists{}
	yamldoc.Pairs(jobs, func(key, node *yaml.Node) {
		w.Jobs = append(w.Jobs, w.job(key, node, labels))
	})
	if w.Plumber.over > 0 {
		return nil, fmt.Errorf("line %d: with the matrices of its jobs, %w", w.Plumber.over, yamldoc.ErrTooManyCopies)
	}
	return w, nil
}

func defaults(node *yaml.Node) (d Defaults) {
	for _, key := range []string{"defaults", "run"} {
		if node = yamldoc.Value(node, key); node == nil || node.Kind != yaml.MappingNode {
			return d
		}
	}
	d.Run.WorkingDirectory = scalar(yamldoc.Value(node, "working-directory"))
	return d
}

func (w *Workflow) job(key, node *yaml.Node, labels labelLists) Job {
	j := Job{ID: key.Value, Plumber: JobFacts{Line: key.Line}}
	if node.Kind != yaml.MappingNode {
		w.Plumber.problem(node, fmt.Sprintf("job %s is a mapping", j.ID))
		return j
	}
	j.If = scalar(yamldoc.Value(node, "if"))
	j.Needs = sequence(yamldoc.Value(node, "needs"))
	j.Permissions = permissions(node)
	j.Environment = environment(yamldoc.Value(node, "environment"))
	j.Env = scalars(yamldoc.Value(node, "env"))
	j.Defaults = defaults(node)
	j.Outputs = scalars(yamldoc.Value(node, "outputs"))
	j.With = scalars(yamldoc.Value(node, "with"))
	j.Secrets = secrets(yamldoc.Value(node, "secrets"))
	j.CacheMode = cacheMode(node)
	if v := yamldoc.Value(node, "continue-on-error"); v != nil {
		j.ContinueOnError = located(v)
	}
	combinations := sync.OnceValue(func() []map[string]string { return w.Plumber.combinations(yamldoc.Value(node, "strategy")) })
	j.RunsOn = runsOn(yamldoc.Value(node, "runs-on"), labels, combinations)
	j.Container = w.container(yamldoc.Value(node, "container"), combinations)
	j.Services = w.services(yamldoc.Value(node, "services"), combinations)
	if uses, written := w.Plumber.uses(node); written {
		j.Uses, j.Plumber.UsesLine = uses.Value, uses.Line
	}
	j.Steps = w.Plumber.steps(yamldoc.Value(node, "steps"), "job "+j.ID)
	for i := range j.Steps {
		j.Steps[i].Plumber.DefaultFolder = cmp.Or(j.Defaults.Run.WorkingDirectory, w.Defaults.Run.WorkingDirectory)
	}
	return j
}

func environment(node *yaml.Node) Scalar {
	if node != nil && node.Kind == yaml.MappingNode {
		node = yamldoc.Value(node, "name")
	}
	if node == nil {
		return Scalar{}
	}
	return located(node)
}

func (w *Workflow) container(node *yaml.Node, combinations func() []map[string]string) *Container {
	if node == nil {
		return nil
	}
	image := node
	if node.Kind == yaml.MappingNode {
		image = yamldoc.Value(node, "image")
		if image == nil {
			return nil
		}
	}
	if image.Kind != yaml.ScalarNode {
		w.Plumber.problem(image, "a container image is a string")
		return nil
	}
	spend := func(c yamldoc.Copies) bool { return w.Plumber.spend(image.Line, c) }
	return &Container{
		Image: image.Value, Env: scalars(yamldoc.Value(node, "env")), Credentials: scalars(yamldoc.Value(node, "credentials")),
		Plumber: ContainerFacts{Line: image.Line, Resolved: expandMatrix(image.Value, combinations, spend)},
	}
}

func (w *Workflow) services(node *yaml.Node, combinations func() []map[string]string) []Container {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	var out []Container
	yamldoc.Pairs(node, func(_, value *yaml.Node) {
		if c := w.container(value, combinations); c != nil {
			out = append(out, *c)
		}
	})
	return out
}
