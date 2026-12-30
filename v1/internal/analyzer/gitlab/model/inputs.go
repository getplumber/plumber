package model

import (
	"maps"
	"regexp"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

var inputPattern = regexp.MustCompile(`\$\[\[\s*inputs\.([\w-]+)\s*\]\]`)

func (s Source) Inputs() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, n := range s.entries() {
		component := yamldoc.Value(n, "component")
		if n.Kind != yaml.MappingNode || component == nil || component.Kind != yaml.ScalarNode {
			continue
		}
		path := NewIncludeEntry(ComponentKind, component.Value, "").Plumber.Path
		out[path] = scalars(yamldoc.Value(n, "inputs"), func(v *yaml.Node) *yaml.Node { return v })
	}
	return out
}

func (s Source) Interpolate(given map[string]string) Source {
	if s.spec == nil || s.root == nil {
		return s
	}
	inputs := scalars(yamldoc.Value(s.spec, "inputs"), func(v *yaml.Node) *yaml.Node { return yamldoc.Value(v, "default") })
	maps.Copy(inputs, given)
	interpolate(s.root, inputs, &s.copied)
	return s
}

func scalars(m *yaml.Node, value func(*yaml.Node) *yaml.Node) map[string]string {
	out := map[string]string{}
	if m == nil {
		return out
	}
	yamldoc.Pairs(m, func(k, v *yaml.Node) {
		if v = value(yamldoc.Resolve(v)); v != nil && v.Kind == yaml.ScalarNode {
			out[k.Value] = v.Value
		}
	})
	return out
}

func interpolate(n *yaml.Node, inputs map[string]string, copied *yamldoc.Copies) {
	if n.Kind == yaml.ScalarNode {
		n.Value = inputPattern.ReplaceAllStringFunc(n.Value, func(m string) string {
			v, ok := inputs[inputPattern.FindStringSubmatch(m)[1]]
			if copied.Text += len(v); ok && !copied.TooMany() {
				return v
			}
			return m
		})
		return
	}
	for _, c := range n.Content {
		interpolate(c, inputs, copied)
	}
}
