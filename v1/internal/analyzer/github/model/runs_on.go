package model

import (
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type RunsOn struct {
	Labels []Scalar `json:"labels,omitempty"`
	Group  Scalar   `json:"group,omitzero"`

	OneText      bool                `json:"-"`
	Combinations []map[string]string `json:"-"`
}

func MatrixVariable() *regexp.Regexp {
	return matrixValueExpr
}

type labelLists map[*yaml.Node][]Scalar

func (l labelLists) of(node *yaml.Node) []Scalar {
	labels, ok := l[node]
	if !ok {
		labels = locatedSequence(node)
		l[node] = labels
	}
	return labels
}

func runsOn(node *yaml.Node, lists labelLists, combinations func() []map[string]string) *RunsOn {
	if node == nil {
		return nil
	}
	out := &RunsOn{OneText: node.Kind == yaml.ScalarNode}
	labels := node
	if node.Kind == yaml.MappingNode {
		labels = yamldoc.Value(node, "labels")
		if group := yamldoc.Value(node, "group"); group != nil {
			out.Group = located(group)
		}
	}
	out.Labels = lists.of(labels)
	readsMatrix := func(s Scalar) bool { return matrixValueExpr.MatchString(s.Value) }
	if readsMatrix(out.Group) || slices.ContainsFunc(out.Labels, readsMatrix) {
		out.Combinations = combinations()
	}
	return out
}
