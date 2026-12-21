package model

import "fmt"

const WorkflowsDir = ".github/workflows"

type Document struct {
	Workflows   []*Workflow       `json:"workflows"`
	Invalid     []string          `json:"-"`
	Environment map[string]string `json:"-"`
}

func (d *Document) Problems() []string {
	var out []string
	for _, w := range d.Workflows {
		for _, p := range w.Problems {
			out = append(out, fmt.Sprintf("%s: %s", w.Path, p))
		}
	}
	return append(out, d.Invalid...)
}
