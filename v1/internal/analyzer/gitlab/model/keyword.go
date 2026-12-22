package model

import "gopkg.in/yaml.v3"

type Keyword struct {
	Value string `json:"value"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

func (c *Config) setting(r ref) *Keyword {
	r, resolved := c.resolve(r)
	if !resolved || r.node == nil || r.node.Kind != yaml.ScalarNode {
		return nil
	}
	return &Keyword{Value: r.node.Value, File: r.file, Line: r.node.Line}
}

func (c *Config) rules(r ref) []Keyword {
	var out []Keyword
	c.items(r, func(rule ref) {
		if rule.node.Kind != yaml.MappingNode {
			return
		}
		if k := c.setting(c.value(rule, "when")); k != nil {
			out = append(out, *k)
		}
	})
	return out
}

type Condition struct {
	If   string `json:"if"`
	When string `json:"when"`
}

func (c *Config) conditions(r ref) []Condition {
	var out []Condition
	c.items(r, func(rule ref) {
		if rule.node.Kind != yaml.MappingNode {
			return
		}
		var cond Condition
		if k := c.setting(c.value(rule, "if")); k != nil {
			cond.If = k.Value
		}
		if k := c.setting(c.value(rule, "when")); k != nil {
			cond.When = k.Value
		}
		out = append(out, cond)
	})
	return out
}

func (c *Config) only(r ref) []string {
	r, resolved := c.resolve(r)
	if !resolved || r.node == nil {
		return nil
	}
	if r.node.Kind == yaml.MappingNode {
		r = c.value(r, "refs")
	}
	var out []string
	c.items(r, func(item ref) {
		if item.node.Kind == yaml.ScalarNode {
			out = append(out, item.node.Value)
		}
	})
	return out
}
