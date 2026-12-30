package model

import (
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Script struct {
	Text string `json:"text"`
	File string `json:"file"`
	Line int    `json:"line"`

	NewShell bool `json:"-"`
}

const (
	beforeScript = "before_script"
	afterScript  = "after_script"
)

var scriptKeywords = []string{beforeScript, "script", afterScript}

func (c *Config) scripts(chain []ref, inherit *yaml.Node) []Script {
	var out []Script
	for _, key := range scriptKeywords {
		first := key == afterScript
		c.items(c.keyword(chain, inherit, key), func(r ref) {
			if r.node.Kind != yaml.ScalarNode || yamldoc.IsNull(r.node) {
				return
			}
			line := r.node.Line
			if r.node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
				line++
			}
			out = append(out, Script{Text: r.node.Value, File: r.file, Line: line, NewShell: first})
			first = false
		})
	}
	return out
}
