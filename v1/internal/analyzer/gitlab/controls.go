package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/functions"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func controls(s *configgitlab.Gitlab) []check.Control {
	c, f := s.Container, s.Functions
	return []check.Control{
		check.NewControl("container", c, container.ForbiddenTags(c.ForbiddenTags), container.AuthorizedSources(c.AuthorizedSources)),
		check.NewControl("functions", f, functions.AuthorizedSources(f.AuthorizedSources)),
	}
}
