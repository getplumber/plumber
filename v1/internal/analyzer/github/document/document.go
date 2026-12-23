package document

import (
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

type Imports struct {
	Workflows []*model.Workflow
	Actions   []*model.Action
}

type Document struct {
	Workflows   []*model.Workflow `json:"workflows"`
	Imports     Imports           `json:"-"`
	Invalid     []string          `json:"-"`
	Environment map[string]string `json:"-"`
}

func (d *Document) files() []*model.File {
	files := make([]*model.File, 0, len(d.Workflows)+len(d.Imports.Workflows)+len(d.Imports.Actions))
	for _, w := range slices.Concat(d.Workflows, d.Imports.Workflows) {
		files = append(files, &w.File)
	}
	for _, a := range d.Imports.Actions {
		files = append(files, &a.File)
	}
	return files
}

func (d *Document) Problems() []string {
	var out []string
	for _, f := range d.files() {
		for _, p := range f.Problems {
			out = append(out, fmt.Sprintf("%s: %s", f.Path, p))
		}
	}
	return append(out, d.Invalid...)
}

func (d *Document) Chains() map[string][]string {
	chains := map[string][]string{}
	for _, f := range d.files() {
		if len(f.Chain) > 0 {
			chains[f.Path] = f.Chain
		}
	}
	return chains
}
