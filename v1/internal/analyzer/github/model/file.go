package model

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func (f *File) decode(data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc)
	switch {
	case errors.Is(err, io.EOF):
		return nil, nil //nolint:nilnil // an empty file has no root, and it is valid
	case err != nil:
		return nil, err
	}
	f.Copied, f.Problems, err = yamldoc.CheckAliases(&doc)
	if err != nil {
		return nil, err
	}
	return yamldoc.Resolve(doc.Content[0]), nil
}

func (f *File) problem(node *yaml.Node, msg string) {
	f.Problems = append(f.Problems, yamldoc.Problem{Line: node.Line, Message: msg})
}

func (f *File) uses(node *yaml.Node) (uses Scalar, written bool) {
	key, value := yamldoc.Entry(node, "uses")
	switch {
	case value == nil || yamldoc.IsNull(value):
		return Scalar{}, false
	case value.Kind != yaml.ScalarNode:
		f.problem(value, "uses is a string")
		return Scalar{}, false
	}
	uses = located(value)
	uses.Line = max(key.Line, node.Line)
	return uses, true
}

func (f *File) steps(node *yaml.Node, owner string) []Step {
	if node == nil {
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		f.problem(node, fmt.Sprintf("the steps of %s are a sequence", owner))
		return nil
	}
	var steps []Step
	for _, s := range node.Content {
		s = yamldoc.Resolve(s)
		if s.Kind != yaml.MappingNode {
			f.problem(s, fmt.Sprintf("a step of %s is a mapping", owner))
			continue
		}
		step := Step{
			ID:               scalar(yamldoc.Value(s, "id")),
			If:               scalar(yamldoc.Value(s, "if")),
			With:             scalars(yamldoc.Value(s, "with")),
			Env:              scalars(yamldoc.Value(s, "env")),
			WorkingDirectory: scalar(yamldoc.Value(s, "working-directory")),
			Plumber:          StepFacts{Line: s.Line},
		}
		if run := yamldoc.Value(s, "run"); run != nil {
			step.Run = located(run)
		}
		if uses, written := f.uses(s); written {
			step.Uses, step.Plumber.Line, step.Plumber.LinesBefore = uses.Value, uses.Line, uses.Line-s.Line
		}
		steps = append(steps, step)
	}
	return steps
}
