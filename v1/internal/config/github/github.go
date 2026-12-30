package github

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/config/control"
	"github.com/getplumber/plumber/v1/internal/config/github/repository"
	"github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type Github struct {
	Workflow   workflow.Workflow     `json:"workflow"`
	Repository repository.Repository `json:"repository"`
}

func Default() *Github {
	return &Github{Workflow: workflow.Default(), Repository: repository.Default()}
}

func Controls() []control.Control {
	return slices.Concat(workflow.Controls(), repository.Controls())
}
