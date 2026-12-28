package gitlab

import (
	"slices"

	"github.com/getplumber/plumber/v1/pkg/config/control"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab/ci"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab/project"
)

type Gitlab struct {
	CI      ci.CI           `json:"ci"`
	Project project.Project `json:"project"`
}

func Default() *Gitlab {
	return &Gitlab{CI: ci.Default(), Project: project.Default()}
}

func Controls() []control.Control {
	return slices.Concat(ci.Controls(), project.Controls())
}
