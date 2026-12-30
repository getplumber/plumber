package model

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type SettingsVariable struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Environment string `json:"environment"`
	Protected   bool   `json:"protected"`
	Masked      bool   `json:"masked"`
}

type Variable struct {
	Value string `json:"value"`
	Raw   bool   `json:"raw,omitempty"`

	Plumber VariableFacts `json:"-"`
}

var predefined = map[string]Variable{"CI_TEMPLATE_REGISTRY_HOST": {Value: "registry.gitlab.com"}}

func (c *Config) variables(r ref) map[string]Variable {
	if r.node == nil || r.node.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]Variable{}
	yamldoc.Pairs(r.node, func(k, v *yaml.Node) {
		at := Variable{Plumber: VariableFacts{File: cmp.Or(c.files[k], r.file), Line: k.Line}}
		if v.Kind == yaml.MappingNode {
			value := yamldoc.Value(v, "value")
			expand := yamldoc.Value(v, "expand")
			if value != nil && value.Kind == yaml.ScalarNode {
				at.Value, at.Raw = value.Value, expand != nil && slices.Contains(yaml11False, expand.Value)
				out[k.Value] = at
			}
			return
		}
		if v.Kind == yaml.ScalarNode && !yamldoc.IsNull(v) {
			at.Value = v.Value
			out[k.Value] = at
		}
	})
	return out
}

func (c *Config) Expand(cicd map[string]Variable) {
	for i := range c.Jobs {
		j := &c.Jobs[i]
		lookup := c.lookup(cicd, j.Variables)
		if j.Image != nil && strings.Contains(j.Image.Name, "$") {
			j.Image.Name = expand(j.Image.Name, lookup, 0)
		}
		j.Environment = expand(j.Environment, lookup, 0)
		c.expandCaches(j)
		for k := range j.Services {
			if s := &j.Services[k]; strings.Contains(s.Name, "$") {
				s.Name = expand(s.Name, lookup, 0)
			}
		}
	}
	if c.Plumber.DefaultImage != nil && strings.Contains(c.Plumber.DefaultImage.Name, "$") {
		c.Plumber.DefaultImage.Name = expand(c.Plumber.DefaultImage.Name, c.lookup(cicd, nil), 0)
	}
}

func (c *Config) lookup(cicd, job map[string]Variable) func(string) (Variable, bool) {
	return func(name string) (Variable, bool) {
		for _, vars := range []map[string]Variable{cicd, job, c.Variables, predefined} {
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
