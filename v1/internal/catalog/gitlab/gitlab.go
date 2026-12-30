// Package gitlab lists the controls of GitLab.
package gitlab

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/catalog/gitlab/ci"
	"github.com/getplumber/plumber/v1/internal/catalog/gitlab/project"
)

func Controls() []catalog.Control {
	return slices.Concat(ci.Controls(), project.Controls())
}
