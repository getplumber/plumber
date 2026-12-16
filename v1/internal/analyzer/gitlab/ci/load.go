package ci

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci/model"
)

const ConfigPath = ".gitlab-ci.yml"

type Document struct {
	CI *model.Config `json:"ci"`
}

func (d *Document) Problems() []string {
	var out []string
	for _, p := range d.CI.Problems {
		out = append(out, fmt.Sprintf("%s: %s", d.CI.Path, p))
	}
	return out
}

func Load(fsys fs.FS) (*Document, error) {
	data, err := fs.ReadFile(fsys, ConfigPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", ConfigPath, err)
	}
	c, err := model.Parse(ConfigPath, data)
	if err != nil {
		return nil, err
	}
	return &Document{CI: c}, nil
}
