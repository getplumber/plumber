// Package github lists the controls of GitHub.
package github

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/catalog/github/repository"
	"github.com/getplumber/plumber/v1/internal/catalog/github/workflow"
)

func Controls() []catalog.Control {
	return slices.Concat(workflow.Controls(), repository.Controls())
}
