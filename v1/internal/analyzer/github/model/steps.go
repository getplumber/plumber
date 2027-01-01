package model

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func (f *File) steps(node *yaml.Node, owner string) []Step {
	r := stepReader{file: f, owner: owner}
	r.list(node, "the steps of "+owner, false)
	r.finish(0)
	return r.steps
}

type stepReader struct {
	file    *File
	owner   string
	steps   []Step
	running []int
}

func (r *stepReader) list(node *yaml.Node, name string, background bool) {
	if node == nil {
		return
	}
	if node.Kind != yaml.SequenceNode {
		r.file.problem(node, name+" are a sequence")
		return
	}
	for _, s := range node.Content {
		s = yamldoc.Resolve(s)
		if s.Kind != yaml.MappingNode {
			r.file.problem(s, fmt.Sprintf("a step of %s is a mapping", r.owner))
			continue
		}
		if group := yamldoc.Value(s, "parallel"); group != nil {
			first := len(r.steps)
			r.list(group, "the parallel steps of "+r.owner, true)
			if !background {
				r.finish(first)
			}
			continue
		}
		r.wait(s)
		if background || strings.EqualFold(scalar(yamldoc.Value(s, "background")), "true") {
			r.running = append(r.running, len(r.steps))
		}
		r.steps = append(r.steps, r.file.step(s))
	}
}

func (r *stepReader) wait(step *yaml.Node) {
	if key, value := yamldoc.Entry(step, "wait-all"); key != nil && !strings.EqualFold(value.Value, "false") {
		r.finish(0)
	}
	for _, key := range []string{"cancel", "wait"} {
		if ids := sequence(yamldoc.Value(step, key)); len(ids) > 0 {
			for _, i := range r.finish(0, ids...) {
				r.steps[i].Plumber.Canceled = key == "cancel"
			}
		}
	}
}

func (r *stepReader) finish(first int, ids ...string) (finished []int) {
	waited := map[string]bool{}
	for _, id := range ids {
		waited[strings.ToLower(id)] = true
	}
	var running []int
	for _, i := range r.running {
		if i < first || len(ids) > 0 && !waited[strings.ToLower(r.steps[i].ID)] {
			running = append(running, i)
			continue
		}
		r.steps[i].Plumber.RunsBeside = len(r.steps) - 1 - i
		finished = append(finished, i)
	}
	r.running = running
	return finished
}

func (f *File) step(node *yaml.Node) Step {
	step := Step{
		ID:               scalar(yamldoc.Value(node, "id")),
		If:               scalar(yamldoc.Value(node, "if")),
		With:             scalars(yamldoc.Value(node, "with")),
		Env:              scalars(yamldoc.Value(node, "env")),
		WorkingDirectory: scalar(yamldoc.Value(node, "working-directory")),
		Plumber:          StepFacts{Line: node.Line},
	}
	if run := yamldoc.Value(node, "run"); run != nil {
		step.Run = located(run)
	}
	if uses, written := f.uses(node); written {
		step.Uses, step.Plumber.Line, step.Plumber.LinesBefore = uses.Value, uses.Line, uses.Line-node.Line
	}
	return step
}
