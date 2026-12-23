package model

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const WorkflowsDir = ".github/workflows"

type Workflow struct {
	File

	Permissions *Permissions `json:"permissions,omitempty"`
	Jobs        []Job        `json:"jobs"`
}

type Job struct {
	ID          string       `json:"id"`
	Line        int          `json:"line"`
	Uses        string       `json:"uses,omitempty"`
	Permissions *Permissions `json:"permissions,omitempty"`
	Container   *Container   `json:"container,omitempty"`
	Steps       []Step       `json:"steps,omitempty"`
}

type Container struct {
	Image    string   `json:"image"`
	Line     int      `json:"line"`
	Resolved []string `json:"resolved,omitempty"`
}

type Step struct {
	Uses string `json:"uses,omitempty"`
	Line int    `json:"line"`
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
	w.Permissions = permissions(root)
	jobs := yamldoc.Value(root, "jobs")
	if jobs == nil {
		return w, nil
	}
	yamldoc.Pairs(jobs, func(key, node *yaml.Node) {
		w.Jobs = append(w.Jobs, w.job(key, node))
	})
	return w, nil
}

func (w *Workflow) job(key, node *yaml.Node) Job {
	j := Job{ID: key.Value, Line: key.Line}
	if node.Kind != yaml.MappingNode {
		w.problem(node, fmt.Sprintf("job %s is a mapping", j.ID))
		return j
	}
	j.Permissions = permissions(node)
	j.Container = w.container(yamldoc.Value(node, "container"))
	if c := j.Container; c != nil {
		c.Resolved = expandMatrixRef(c.Image, matrixCombinations(yamldoc.Value(node, "strategy")))
	}
	if uses := w.uses(node); uses != nil {
		j.Uses = uses.Value
	}
	j.Steps = w.steps(yamldoc.Value(node, "steps"), "job "+j.ID)
	return j
}

func (w *Workflow) container(node *yaml.Node) *Container {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.MappingNode {
		node = yamldoc.Value(node, "image")
		if node == nil {
			return nil
		}
	}
	if node.Kind != yaml.ScalarNode {
		w.problem(node, "a container image is a string")
		return nil
	}
	return &Container{Image: node.Value, Line: node.Line}
}
