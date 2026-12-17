package model

import (
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Variable struct {
	Value string
	Raw   bool
}

var predefined = map[string]Variable{"CI_TEMPLATE_REGISTRY_HOST": {Value: "registry.gitlab.com"}}

func variables(node *yaml.Node) map[string]Variable {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]Variable{}
	yamldoc.Pairs(node, func(k, v *yaml.Node) {
		if v.Kind == yaml.MappingNode {
			value := yamldoc.Value(v, "value")
			expand := yamldoc.Value(v, "expand")
			if value != nil && value.Kind == yaml.ScalarNode {
				out[k.Value] = Variable{Value: value.Value, Raw: expand != nil && slices.Contains(yaml11False, expand.Value)}
			}
			return
		}
		if v.Kind == yaml.ScalarNode && !yamldoc.IsNull(v) {
			out[k.Value] = Variable{Value: v.Value}
		}
	})
	return out
}

func (c *Config) Expand(cicd map[string]Variable) {
	for i := range c.Jobs {
		if img := c.Jobs[i].Image; img != nil && strings.Contains(img.Ref, "$") {
			img.Ref = expand(img.Ref, c.lookup(cicd, c.Jobs[i].variables), 0)
		}
	}
	if c.Default != nil && strings.Contains(c.Default.Ref, "$") {
		c.Default.Ref = expand(c.Default.Ref, c.lookup(cicd, nil), 0)
	}
}

func (c *Config) lookup(cicd, job map[string]Variable) func(string) (Variable, bool) {
	return func(name string) (Variable, bool) {
		for _, vars := range []map[string]Variable{cicd, job, c.variables, predefined} {
			if v, ok := vars[name]; ok {
				return v, true
			}
		}
		return Variable{}, false
	}
}

var reference = regexp.MustCompile(`\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

const maxExpand = 5

func expand(s string, lookup func(string) (Variable, bool), depth int) string {
	return reference.ReplaceAllStringFunc(s, func(m string) string {
		sub := reference.FindStringSubmatch(m)
		name := sub[1] + sub[2]
		v, ok := lookup(name)
		switch {
		case name == "" || !ok:
			return m
		case v.Raw || depth >= maxExpand:
			return v.Value
		}
		return expand(v.Value, lookup, depth+1)
	})
}
