package github

import (
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const WorkflowsDir = ".github/workflows"

type Document struct {
	Workflows   []*model.Workflow `json:"workflows"`
	Environment map[string]string `json:"-"`
	invalid     []string
}

func (d *Document) Problems() []string {
	var out []string
	for _, w := range d.Workflows {
		for _, p := range w.Problems {
			out = append(out, fmt.Sprintf("%s: %s", w.Path, p))
		}
	}
	return append(out, d.invalid...)
}

func isWorkflowFile(name string) bool {
	ext := path.Ext(name)
	return ext == ".yml" || ext == ".yaml"
}

func Load(fsys fs.FS) (*Document, error) {
	d := &Document{Workflows: []*model.Workflow{}}
	entries, err := fs.ReadDir(fsys, WorkflowsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", WorkflowsDir, err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !isWorkflowFile(e.Name()) {
			continue
		}
		p := WorkflowsDir + "/" + e.Name()
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		w, err := model.Parse(p, data)
		if err != nil {
			d.invalid = append(d.invalid, err.Error())
			continue
		}
		d.Workflows = append(d.Workflows, w)
	}
	return d, nil
}
