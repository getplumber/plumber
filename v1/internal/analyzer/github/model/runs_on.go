package model

import (
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

var matrixVariable = regexp.MustCompile(`(?i)\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}`)

type RunsOn struct {
	Labels []Scalar `json:"labels,omitempty"`
	Group  Scalar   `json:"group,omitzero"`

	Plumber RunsOnFacts `json:"-"`
}

func MatrixVariable() *regexp.Regexp {
	return matrixVariable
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
	out := &RunsOn{Plumber: RunsOnFacts{OneText: node.Kind == yaml.ScalarNode}}
	labels := node
	if node.Kind == yaml.MappingNode {
		labels = yamldoc.Value(node, "labels")
		if group := yamldoc.Value(node, "group"); group != nil {
			out.Group = located(group)
		}
	}
	out.Labels = lists.of(labels)
	readsMatrix := func(s Scalar) bool { return matrixExpr.MatchString(s.Value) }
	if readsMatrix(out.Group) || slices.ContainsFunc(out.Labels, readsMatrix) {
		out.Plumber.Combinations = combinations()
	}
	return out
}

func (r *RunsOn) Runners() []string {
	out := []string{}
	if r == nil || r.Group != (Scalar{}) {
		return out
	}
	combinations := func() []map[string]string { return r.Plumber.Combinations }
	expanded, read := 0, 0
	spend := func(yamldoc.Copies) bool {
		read++
		return read <= maxMatrixRefs*maxMatrixJobs
	}
	for _, label := range r.Labels {
		var resolved []string
		if expanded < maxMatrixRefs {
			resolved = expandMatrix(label.Value, combinations, spend)
			expanded += len(resolved)
		}
		if resolved == nil {
			resolved = []string{label.Value}
		}
		out = append(out, resolved...)
	}
	return out
}
