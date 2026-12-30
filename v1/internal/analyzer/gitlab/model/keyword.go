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

func (c *Config) ruleWhens(r ref) []Keyword {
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

type Rule struct {
	If   string `json:"if"`
	When string `json:"when"`

	Plumber RuleFacts `json:"-"`
}

func (c *Config) rules(r ref) []Rule {
	var out []Rule
	c.items(r, func(item ref) {
		if item.node.Kind != yaml.MappingNode {
			return
		}
		rule := Rule{Plumber: RuleFacts{File: item.file, Line: item.node.Line}}
		if k := c.setting(c.value(item, "if")); k != nil {
			rule.If = k.Value
		}
		if k := c.setting(c.value(item, "when")); k != nil {
			rule.When = k.Value
		}
		out = append(out, rule)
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
