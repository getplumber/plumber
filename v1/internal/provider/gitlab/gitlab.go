// Package gitlab reads a project's GitLab CI configuration into the input of
// the GitLab policies.
package gitlab

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/getplumber/plumber/v1/internal/provider/gitlab/model"
)

// CIConfigPath is the CI configuration file GitLab reads by default. A
// project can set another one in its settings, which the API holds; reading
// it waits for the settings step.
const CIConfigPath = ".gitlab-ci.yml"

// Files reads the files of one commit. *snapshot.Snapshot implements it.
type Files interface {
	ReadFile(name string) ([]byte, error)
}

// Gitlab is the document the GitLab policies read.
type Gitlab struct {
	CI *model.Config `json:"ci"`
}

// Provider returns "gitlab", the key of the controls in the policy input. It
// makes *Gitlab a policy.Document.
func (*Gitlab) Provider() string {
	return "gitlab"
}

// Problems returns the nodes left out because their shape is wrong, as
// "<file>: line <n>: <message>".
func (g *Gitlab) Problems() []string {
	var out []string
	for _, p := range g.CI.Problems {
		out = append(out, fmt.Sprintf("%s: %s", g.CI.Path, p))
	}
	return out
}

// Load reads the CI configuration of files. A project without one gives a
// configuration with no job.
func Load(files Files) (*Gitlab, error) {
	data, err := files.ReadFile(CIConfigPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// No CI file: parsed as an empty file, it gives a configuration with no job.
	case err != nil:
		return nil, err
	}
	c, err := model.Parse(CIConfigPath, data)
	if err != nil {
		return nil, err
	}
	return &Gitlab{CI: c}, nil
}
