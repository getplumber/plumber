package gitlab

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/getplumber/plumber/v1/internal/provider/gitlab/model"
)

const CIConfigPath = ".gitlab-ci.yml"

type Files interface {
	ReadFile(name string) ([]byte, error)
}

type Gitlab struct {
	CI *model.Config `json:"ci"`
}

func (*Gitlab) Provider() string {
	return "gitlab"
}

func (g *Gitlab) Problems() []string {
	var out []string
	for _, p := range g.CI.Problems {
		out = append(out, fmt.Sprintf("%s: %s", g.CI.Path, p))
	}
	return out
}

func Load(files Files) (*Gitlab, error) {
	data, err := files.ReadFile(CIConfigPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	c, err := model.Parse(CIConfigPath, data)
	if err != nil {
		return nil, err
	}
	return &Gitlab{CI: c}, nil
}
