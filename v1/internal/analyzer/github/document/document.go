package document

import (
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

type Imports struct {
	Workflows []*model.Workflow
	Actions   []*model.Action
	Invalid   []InvalidFile
	Unread    int
}

type InvalidFile struct {
	Path string
	Err  error
}

func (f InvalidFile) String() string {
	return fmt.Sprintf("parse %s: %v", f.Path, f.Err)
}

type Step struct {
	model.Step

	File string
	Job  string
}

type Document struct {
	Workflows   []*model.Workflow `json:"workflows"`
	Imports     Imports           `json:"-"`
	Invalid     []InvalidFile     `json:"-"`
	Environment map[string]string `json:"-"`
}

func (d *Document) AllWorkflows() []*model.Workflow {
	return slices.Concat(d.Workflows, d.Imports.Workflows)
}

func (d *Document) AllSteps() []Step {
	var out []Step
	add := func(file, job string, steps []model.Step) {
		for _, step := range steps {
			out = append(out, Step{Step: step, File: file, Job: job})
		}
	}
	for _, w := range d.AllWorkflows() {
		for _, job := range w.Jobs {
			add(w.Path, job.ID, job.Steps)
		}
	}
	for _, a := range d.Imports.Actions {
		add(a.Path, "", a.Runs.Steps)
	}
	return out
}

func (d *Document) files() []*model.File {
	files := make([]*model.File, 0, len(d.Workflows)+len(d.Imports.Workflows)+len(d.Imports.Actions))
	for _, w := range d.AllWorkflows() {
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
	for _, f := range slices.Concat(d.Invalid, d.Imports.Invalid) {
		out = append(out, f.String())
	}
	return out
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
