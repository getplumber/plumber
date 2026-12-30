// Package gitlab holds the gitlab settings of .plumber.yaml.
package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
	"github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type Gitlab struct {
	CI      ci.CI           `json:"ci"`
	Project project.Project `json:"project"`
}

func Default() *Gitlab {
	return &Gitlab{CI: ci.Default(), Project: project.Default()}
}
