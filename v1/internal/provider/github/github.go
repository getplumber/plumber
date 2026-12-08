// Package github reads a repository's GitHub Actions workflows into the
// input of the GitHub policies.
package github

import (
	"fmt"
	"path"

	"github.com/getplumber/plumber/v1/internal/provider/github/model"
)

// WorkflowsDir is where GitHub reads the workflows from. It doesn't look in
// subdirectories.
const WorkflowsDir = ".github/workflows"

// Files reads the files of one commit. *snapshot.Snapshot implements it.
type Files interface {
	ReadFile(name string) ([]byte, error)
	ReadDir(dir, pattern string) ([]string, error)
}

// Github is the document the GitHub policies read.
type Github struct {
	Workflows []*model.Workflow `json:"workflows"`
	// invalid are the parse errors of the workflow files that are not valid
	// YAML. Load leaves those files out, so one broken file doesn't stop the
	// analysis of the others.
	invalid []string
}

// Provider returns "github", the key of the controls in the policy input. It
// makes *Github a policy.Document.
func (*Github) Provider() string {
	return "github"
}

// Problems returns the nodes of every workflow left out because their shape
// is wrong, as "<file>: line <n>: <message>", then the parse error of each
// file left out because it is not valid YAML.
func (g *Github) Problems() []string {
	var out []string
	for _, w := range g.Workflows {
		for _, p := range w.Problems {
			out = append(out, fmt.Sprintf("%s: %s", w.Path, p))
		}
	}
	return append(out, g.invalid...)
}

// Load reads every workflow of files, the .yml and .yaml files of
// WorkflowsDir, in name order. A repository with no workflow gives an empty
// input. A file that is not valid YAML is left out, and its parse error
// becomes one of the Problems.
func Load(files Files) (*Github, error) {
	paths, err := files.ReadDir(WorkflowsDir, "*")
	if err != nil {
		return nil, err
	}
	g := &Github{Workflows: []*model.Workflow{}}
	for _, p := range paths {
		if ext := path.Ext(p); ext != ".yml" && ext != ".yaml" {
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
