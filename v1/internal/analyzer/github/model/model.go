package model

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const WorkflowsDir = ".github/workflows"

type Workflow struct {
	Path     string            `json:"path"`
	Jobs     []Job             `json:"jobs"`
	Problems []yamldoc.Problem `json:"-"`
}

type Job struct {
	ID        string `json:"id"`
	Line      int    `json:"line"`
	Container *Image `json:"container,omitempty"`
	Steps     []Step `json:"steps,omitempty"`
}

type Image struct {
	Ref      string   `json:"ref"`
	Line     int      `json:"line"`
	Resolved []string `json:"resolved,omitempty"`
}

type Step struct {
	Uses string `json:"uses,omitempty"`
	Line int    `json:"line"`
}

func Parse(path string, data []byte) (*Workflow, error) {
	w := &Workflow{Path: path, Jobs: []Job{}}
	var doc yaml.Node
	err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc)
	switch {
	case errors.Is(err, io.EOF):
		return w, nil
	case err != nil:
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	root := yamldoc.Resolve(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		w.problem(root, "a workflow is a mapping")
		return w, nil
	}
	jobs := yamldoc.Value(root, "jobs")
	if jobs == nil {
		return w, nil
	}
	if jobs.Kind != yaml.MappingNode {
		w.problem(jobs, "jobs is a mapping")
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
	j.Container = w.container(yamldoc.Value(node, "container"))
	if c := j.Container; c != nil {
		c.Resolved = expandMatrixRef(c.Ref, matrixCombinations(yamldoc.Value(node, "strategy")))
	}
	steps := yamldoc.Value(node, "steps")
	if steps == nil {
		return j
	}
	if steps.Kind != yaml.SequenceNode {
		w.problem(steps, fmt.Sprintf("the steps of job %s are a sequence", j.ID))
		return j
	}
	for _, s := range steps.Content {
		s = yamldoc.Resolve(s)
		if s.Kind != yaml.MappingNode {
			w.problem(s, fmt.Sprintf("a step of job %s is a mapping", j.ID))
			continue
		}
		step := Step{Line: s.Line}
		if uses := yamldoc.Value(s, "uses"); uses != nil {
			if uses.Kind == yaml.ScalarNode {
				step.Uses, step.Line = uses.Value, uses.Line
			} else {
				w.problem(uses, "uses is a string")
			}
		}
		j.Steps = append(j.Steps, step)
	}
	return j
}

func (w *Workflow) container(node *yaml.Node) *Image {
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
	return &Image{Ref: node.Value, Line: node.Line}
}

func (w *Workflow) problem(node *yaml.Node, msg string) {
	w.Problems = append(w.Problems, yamldoc.Problem{Line: node.Line, Message: msg})
}
