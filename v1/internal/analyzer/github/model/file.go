package model

import (
	"bytes"
	"errors"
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
