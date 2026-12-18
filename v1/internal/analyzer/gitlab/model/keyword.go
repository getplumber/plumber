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
	c.items(r, 0, func(rule ref) {
		if rule.node.Kind != yaml.MappingNode {
			return
		}
		if k := c.setting(c.value(rule, "when")); k != nil {
			out = append(out, *k)
		}
	})
	return out
}
