// Package model is the typed GitHub Actions workflow, with the line of every
// node it keeps. It holds only what the controls rewritten so far read, named
// as SchemaStore's github-workflow.json names it: the jobs, their container
// and their steps' uses. A container written with matrix values also has the
// references its matrix resolves it to.
//
// A node whose shape the schema doesn't allow is left out with a Problem,
// never an error: parsing goes on (docs/project-structure.md, "Target
// layout").
package model

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/provider/yamldoc"
)

// Workflow is one workflow file.
type Workflow struct {
	// Path is the file's path from the repository root.
	Path string `json:"path"`
	// Jobs are in file order.
	Jobs []Job `json:"jobs"`
	// Problems are the nodes left out because their shape is wrong.
	Problems []yamldoc.Problem `json:"-"`
}

// Job is one entry of the workflow's jobs.
type Job struct {
	// ID is the job's key under jobs.
	ID   string `json:"id"`
	Line int    `json:"line"`
	// Container is the job's container image, from `container: <image>` or
	// `container: {image: <image>}`; nil when the job has none.
	Container *Image `json:"container,omitempty"`
	Steps     []Step `json:"steps,omitempty"`
}

// Image is an image reference as written, with its line.
type Image struct {
	Ref  string `json:"ref"`
	Line int    `json:"line"`
	// Resolved are the references Ref stands for when it is built from
	// `${{ matrix.<key> }}` values and the job's matrix gives a literal for
	// each: one per combination, sorted, without duplicates. It is empty
	// when Ref holds no matrix value or can't be resolved.
	Resolved []string `json:"resolved,omitempty"`
}

// Step is one step of a job.
type Step struct {
	// Uses is the action or image the step runs, as written; empty for a
	// `run` step.
	Uses string `json:"uses,omitempty"`
	Line int    `json:"line"`
}

// Parse returns the workflow at path. Only invalid YAML is an error.
func Parse(path string, data []byte) (*Workflow, error) {
	w := &Workflow{Path: path, Jobs: []Job{}}
	var doc yaml.Node
	err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc)
	if errors.Is(err, io.EOF) {
		return w, nil // an empty file has no job
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	root := yamldoc.Resolve(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		w.problem(root, "a workflow is a mapping")
		return w, nil
	}
	jobs := value(root, "jobs")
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
	j.Container = w.container(value(node, "container"))
	if c := j.Container; c != nil {
		c.Resolved = expandMatrixRef(c.Ref, matrixCombinations(value(node, "strategy")))
	}
	steps := value(node, "steps")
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
		if uses := value(s, "uses"); uses != nil {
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

// container reads `container: <image>` or `container: {image: <image>}`.
func (w *Workflow) container(node *yaml.Node) *Image {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.MappingNode {
		node = value(node, "image")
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

// value returns the value of key in the mapping m, or nil (see
// yamldoc.Value).
func value(m *yaml.Node, key string) *yaml.Node {
	return yamldoc.Value(m, key)
}
