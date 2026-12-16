package github

import (
	"fmt"
	"path"

	"github.com/getplumber/plumber/v1/internal/provider/github/model"
)

const WorkflowsDir = ".github/workflows"

type Files interface {
	ReadFile(name string) ([]byte, error)
	ReadDir(dir string) []string
}

type Github struct {
	Workflows []*model.Workflow `json:"workflows"`
	invalid   []string
}

func (*Github) Provider() string {
	return "github"
}

func (g *Github) Problems() []string {
	var out []string
	for _, w := range g.Workflows {
		for _, p := range w.Problems {
			out = append(out, fmt.Sprintf("%s: %s", w.Path, p))
		}
	}
	return append(out, g.invalid...)
}

func isWorkflowFile(name string) bool {
	ext := path.Ext(name)
	return ext == ".yml" || ext == ".yaml"
}

func Load(files Files) (*Github, error) {
	g := &Github{Workflows: []*model.Workflow{}}
	for _, p := range files.ReadDir(WorkflowsDir) {
		if !isWorkflowFile(p) {
			continue
		}
		data, err := files.ReadFile(p)
		if err != nil {
			return nil, err
		}
		w, err := model.Parse(p, data)
		if err != nil {
			g.invalid = append(g.invalid, err.Error())
			continue
		}
		g.Workflows = append(g.Workflows, w)
	}
	return g, nil
}
