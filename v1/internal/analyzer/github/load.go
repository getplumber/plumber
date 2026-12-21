package github

import (
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func isWorkflowFile(name string) bool {
	ext := path.Ext(name)
	return ext == ".yml" || ext == ".yaml"
}

func Load(fsys fs.FS) (*document.Document, error) {
	d := &document.Document{Workflows: []*model.Workflow{}}
	entries, err := fs.ReadDir(fsys, model.WorkflowsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", model.WorkflowsDir, err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !isWorkflowFile(e.Name()) {
			continue
		}
		p := model.WorkflowsDir + "/" + e.Name()
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		w, err := model.Parse(p, data)
		if err != nil {
			d.Invalid = append(d.Invalid, err.Error())
			continue
		}
		d.Workflows = append(d.Workflows, w)
	}
	return d, nil
}
