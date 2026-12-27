package model

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const WorkflowsDir = ".github/workflows"

type Workflow struct {
	File

	Name        string            `json:"name,omitempty"`
	On          On                `json:"on,omitempty"`
	Permissions *Permissions      `json:"permissions,omitempty"`
	Env         map[string]Scalar `json:"env,omitempty"`
	CacheMode   *CacheMode        `json:"cache-mode,omitempty"`
	Jobs        []Job             `json:"jobs"`
}

type Job struct {
	ID              string            `json:"id"`
	Line            int               `json:"line"`
	If              string            `json:"if,omitempty"`
	Uses            string            `json:"uses,omitempty"`
	UsesLine        int               `json:"-"`
	Permissions     *Permissions      `json:"permissions,omitempty"`
	Env             map[string]Scalar `json:"env,omitempty"`
	Outputs         map[string]Scalar `json:"outputs,omitempty"`
	CacheMode       *CacheMode        `json:"cache-mode,omitempty"`
	ContinueOnError Scalar            `json:"continue-on-error,omitzero"`
	RunsOn          *RunsOn           `json:"runs-on,omitempty"`
	Container       *Container        `json:"container,omitempty"`
	Services        []Container       `json:"services,omitempty"`
	Steps           []Step            `json:"steps,omitempty"`
	With            map[string]Scalar `json:"with,omitempty"`
	Secrets         *Secrets          `json:"secrets,omitempty"`
}

type Container struct {
	Image       string            `json:"image"`
	Line        int               `json:"line"`
	Env         map[string]Scalar `json:"env,omitempty"`
	Credentials map[string]Scalar `json:"credentials,omitempty"`
	Resolved    []string          `json:"resolved,omitempty"`
}

func (c Container) References() []string {
	if len(c.Resolved) > 0 {
		return c.Resolved
	}
	if c.Image == "" {
		return nil
	}
	return []string{c.Image}
}

type Step struct {
	ID   string            `json:"id,omitempty"`
	Line int               `json:"line"`
	If   string            `json:"if,omitempty"`
	Uses string            `json:"uses,omitempty"`
	With map[string]Scalar `json:"with,omitempty"`
	Run  Scalar            `json:"run,omitzero"`
	Env  map[string]Scalar `json:"env,omitempty"`
}

func Conditions(ifs ...string) []string {
	return slices.DeleteFunc(append([]string{}, ifs...), func(s string) bool { return s == "" })
}

func Parse(path string, data []byte) (*Workflow, error) {
	w := &Workflow{Path: path, Jobs: []Job{}}
	root, err := decode(data)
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
	jobs := yamldoc.Value(root, "jobs")
	if jobs == nil {
		return w, nil
	}
	labels := labelLists{}
	yamldoc.Pairs(jobs, func(key, node *yaml.Node) {
		w.Jobs = append(w.Jobs, w.job(key, node, labels))
	})
	return w, nil
}

func (w *Workflow) job(key, node *yaml.Node, labels labelLists) Job {
	j := Job{ID: key.Value, Line: key.Line}
	if node.Kind != yaml.MappingNode {
		w.problem(node, fmt.Sprintf("job %s is a mapping", j.ID))
		return j
	}
	j.If = scalar(yamldoc.Value(node, "if"))
	j.Permissions = permissions(node)
	j.Env = scalars(yamldoc.Value(node, "env"))
	j.Outputs = scalars(yamldoc.Value(node, "outputs"))
	j.With = scalars(yamldoc.Value(node, "with"))
	j.Secrets = secrets(yamldoc.Value(node, "secrets"))
	j.CacheMode = cacheMode(node)
	if v := yamldoc.Value(node, "continue-on-error"); v != nil {
		j.ContinueOnError = located(v)
	}
	combinations := sync.OnceValue(func() []map[string]string { return matrixCombinations(yamldoc.Value(node, "strategy")) })
	j.RunsOn = runsOn(yamldoc.Value(node, "runs-on"), labels, combinations)
	j.Container = w.container(yamldoc.Value(node, "container"), combinations)
	j.Services = w.services(yamldoc.Value(node, "services"), combinations)
	if uses := w.uses(node); uses != nil {
		j.Uses, j.UsesLine = uses.Value, uses.Line
	}
	j.Steps = w.steps(yamldoc.Value(node, "steps"), "job "+j.ID)
	return j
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
		w.problem(image, "a container image is a string")
		return nil
	}
	return &Container{
		Image: image.Value, Line: image.Line,
		Env: scalars(yamldoc.Value(node, "env")), Credentials: scalars(yamldoc.Value(node, "credentials")), Resolved: expandMatrixRef(image.Value, combinations),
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
