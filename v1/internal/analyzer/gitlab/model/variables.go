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
			expand := yamldoc.Value(v, "expand")
			at.Raw = expand != nil && slices.Contains(yaml11False, expand.Value)
			v = yamldoc.Value(v, "value")
		}
		if v == nil || v.Kind != yaml.ScalarNode || yamldoc.IsNull(v) || !c.spend(at.Plumber.File, k.Line, len(v.Value)) {
			return
		}
		at.Value = v.Value
		out[k.Value] = at
	})
	return out
}

func (c *Config) JobVariable(job Job, name string) (Variable, bool) {
	if v, ok := job.Variables[name]; ok {
		return v, true
	}
	if !job.Plumber.GlobalVariables.Includes(name) {
		return Variable{}, false
	}
	v, ok := c.Variables[name]
	return v, ok
}

func (c *Config) Expand(cicd map[string]Variable) {
	for i := range c.Jobs {
		j := &c.Jobs[i]
		lookup := c.lookup(cicd, *j)
		c.expandImage(j.Image, lookup)
		if !j.hasImage() && c.takesDefaultImage(*j) && strings.Contains(c.Plumber.DefaultImage.Name, "$") {
			j.Plumber.InheritedImage = new(*c.Plumber.DefaultImage)
			c.expandImage(j.Plumber.InheritedImage, lookup)
		}
		j.Environment = c.expand(j.Environment, j.Plumber.File, j.Plumber.Line, lookup)
		c.expandCaches(j)
		for k := range j.Services {
			c.expandImage(&j.Services[k], lookup)
		}
	}
	c.expandImage(c.Plumber.DefaultImage, c.lookup(cicd, Job{}))
}

func (c *Config) expandImage(img *Image, lookup func(string) (Variable, bool)) {
	if img != nil {
		img.Name = c.expand(img.Name, img.Plumber.File, img.Plumber.Line, lookup)
	}
}

func (c *Config) lookup(cicd map[string]Variable, job Job) func(string) (Variable, bool) {
	return func(name string) (Variable, bool) {
		if v, ok := cicd[name]; ok {
			return v, true
		}
		if v, ok := c.JobVariable(job, name); ok {
			return v, true
		}
		v, ok := predefined[name]
		return v, ok
	}
}

var reference = regexp.MustCompile(`\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

const maxExpand = 5

func (c *Config) expand(s, file string, line int, lookup func(string) (Variable, bool)) string {
	var expanded func(s string, depth int) string
	expanded = func(s string, depth int) string {
		return reference.ReplaceAllStringFunc(s, func(m string) string {
			sub := reference.FindStringSubmatch(m)
			name := sub[1] + sub[2]
			v, ok := lookup(name)
			switch {
			case name == "" || !ok:
				return m
			case !c.spend(file, line, len(v.Value)):
				return ""
			case v.Raw || depth >= maxExpand:
				return v.Value
			}
			return expanded(v.Value, depth+1)
		})
	}
	return expanded(s, 0)
}
