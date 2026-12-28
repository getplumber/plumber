package model

import (
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const Hardcoded = "hardcoded"

type Origin struct {
	Kind     string
	Location string
	Project  string
	Ref      string
}

var overridingKeys = []string{
	afterScript, "allow_failure", "artifacts", beforeScript, "cache", "coverage", "dast_configuration",
	"dependencies", "environment", "identity", "image", "inherit", "interruptible", "manual_confirmation", "needs",
	"pages", "parallel", "release", "resource_group", "retry", "rules", "script", "secrets", "services", "stage",
	"tags", "timeout", "trigger", "when",
}

func (c *Config) own(file string) bool {
	return slices.Contains(c.Plumber.ProjectFiles, file)
}

func (c *Config) origin(key *yaml.Node) (o Origin, overrides []string) {
	file, known := c.included(key.Value)
	switch {
	case !known:
		return Origin{}, nil
	case file == "":
		return Origin{Kind: Hardcoded}, nil
	case !slices.ContainsFunc(c.defs[key.Value], c.own):
		return c.origins[file], nil
	}
	return c.origins[file], c.overrides(c.top(key.Value).node, false)
}

func (c *Config) included(name string) (file string, known bool) {
	return c.includedFrom(name, map[string]bool{})
}

func (c *Config) includedFrom(name string, seen map[string]bool) (file string, known bool) {
	if f, ok := c.external(name); ok {
		return f, true
	}
	if seen[name] {
		return "", true
	}
	seen[name] = true
	bases, resolved := c.resolve(c.value(c.top(name), "extends"))
	if !resolved {
		return "", false
	}
	for _, base := range extends(bases.node) {
		if len(c.defs[base]) == 0 {
			return "", false
		}
		if f, known := c.includedFrom(base, seen); !known || f != "" {
			return f, known
		}
	}
	return "", true
}

func (c *Config) external(name string) (string, bool) {
	i := slices.IndexFunc(c.defs[name], func(f string) bool { return !c.own(f) })
	if i < 0 {
		return "", false
	}
	return c.defs[name][i], true
}

func (c *Config) overrides(node *yaml.Node, mine bool) []string {
	var keys []string
	c.walk(node, mine, func(k string) {
		if slices.Contains(overridingKeys, k) && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	})
	slices.Sort(keys)
	return keys
}

func (c *Config) walk(node *yaml.Node, mine bool, yield func(string)) {
	node = yamldoc.Resolve(node)
	if node.Kind == yaml.SequenceNode {
		for _, n := range node.Content {
			c.walk(n, mine, yield)
		}
		return
	}
	yamldoc.Pairs(node, func(k, v *yaml.Node) {
		m := mine
		if f, ok := c.files[k]; ok {
			m = c.own(f)
		}
		if m {
			yield(k.Value)
		}
		c.walk(v, m, yield)
	})
}
