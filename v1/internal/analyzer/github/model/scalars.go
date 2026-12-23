package model

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const textTag = "!!str"

type Scalar struct {
	Value     string `json:"value"`
	Line      int    `json:"line"`
	Literal   bool   `json:"literal,omitempty"`
	Rewritten bool   `json:"-"`
}

func (s Scalar) LineAt(n int) int {
	if s.Literal {
		return s.Line + n - 1
	}
	return s.Line
}

func located(node *yaml.Node) Scalar {
	s := Scalar{Value: scalar(node), Line: node.Line, Literal: node.Style&yaml.LiteralStyle != 0}
	if node.Kind == yaml.ScalarNode {
		tag := node.ShortTag()
		s.Rewritten = tag != textTag && tag != "!!bool"
	}
	if s.Literal || node.Style&yaml.FoldedStyle != 0 {
		s.Line++
	}
	return s
}

func scalar(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

func sequence(node *yaml.Node) []string {
	var out []string
	for _, s := range locatedSequence(node) {
		out = append(out, s.Value)
	}
	return out
}

func locatedSequence(node *yaml.Node) []Scalar {
	switch {
	case node == nil:
		return nil
	case node.Kind == yaml.ScalarNode:
		return []Scalar{located(node)}
	case node.Kind != yaml.SequenceNode:
		return nil
	}
	var out []Scalar
	for _, item := range node.Content {
		if s := located(yamldoc.Resolve(item)); s.Value != "" {
			out = append(out, s)
		}
	}
	return out
}

func scalars(node *yaml.Node) map[string]Scalar {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]Scalar{}
	yamldoc.Pairs(node, func(key, value *yaml.Node) {
		if value.Kind == yaml.ScalarNode {
			out[key.Value] = located(value)
		}
	})
	return out
}

func Lookup(m map[string]Scalar, name string) (Scalar, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return Scalar{}, false
}
