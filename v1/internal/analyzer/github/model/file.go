package model

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type File struct {
	Path      string            `json:"path"`
	Reference Reference         `json:"-"`
	Chain     []string          `json:"-"`
	Problems  []yamldoc.Problem `json:"-"`
}

func decode(data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc)
	switch {
	case errors.Is(err, io.EOF):
		return nil, nil //nolint:nilnil // an empty file has no root, and it is valid
	case err != nil:
		return nil, err
	}
	return yamldoc.Resolve(doc.Content[0]), nil
}

func (f *File) problem(node *yaml.Node, msg string) {
	f.Problems = append(f.Problems, yamldoc.Problem{Line: node.Line, Message: msg})
}

func (f *File) uses(node *yaml.Node) *yaml.Node {
	uses := yamldoc.Value(node, "uses")
	if uses == nil || uses.Kind == yaml.ScalarNode {
		return uses
	}
	f.problem(uses, "uses is a string")
	return nil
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
			ID:   scalar(yamldoc.Value(s, "id")),
			Line: s.Line,
			If:   scalar(yamldoc.Value(s, "if")),
			With: scalars(yamldoc.Value(s, "with")),
			Env:  scalars(yamldoc.Value(s, "env")),
		}
		if run := yamldoc.Value(s, "run"); run != nil {
			step.Run, step.RunLine = scalar(run), run.Line
			step.RunLiteral = run.Style&yaml.LiteralStyle != 0
			if step.RunLiteral || run.Style&yaml.FoldedStyle != 0 {
				step.RunLine++
			}
		}
		if uses := f.uses(s); uses != nil {
			step.Uses, step.Line = uses.Value, uses.Line
		}
		steps = append(steps, step)
	}
	return steps
}
