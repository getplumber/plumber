package github

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func controls(s *configgithub.Github) []policy.Control {
	c := s.Container
	return []policy.Control{
		policy.NewControl("container", c.Enabled,
			policy.Check{Name: "forbidden_tags", Enabled: c.ForbiddenTags.Enabled, Config: c.ForbiddenTags},
		),
	}
}
