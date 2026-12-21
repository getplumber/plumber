package document

import "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"

type Document struct {
	CI          *model.Config       `json:"ci"`
	Project     *model.Project      `json:"project,omitempty"`
	Scripts     map[string][]string `json:"-"`
	Host        string              `json:"-"`
	Environment map[string]string   `json:"-"`
}

func (d *Document) Problems() []string {
	var out []string
	for _, p := range d.CI.Problems {
		out = append(out, p.String())
	}
	return out
}
