package github

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/container"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func controls(s *configgithub.Github) []check.Control {
	c := s.Container
	return []check.Control{
		check.NewControl("container", c, container.ForbiddenTags(c.ForbiddenTags)),
	}
}
