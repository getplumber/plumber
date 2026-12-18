package github

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

var workflows = policy.Need{Name: "workflows", Paths: []string{"/" + WorkflowsDir + "/*"}, Offline: true}

func controls(s *configgithub.Github) []policy.Control {
	c := s.Container
	return []policy.Control{
		policy.NewControl("container", c,
			policy.Check{Name: "forbidden_tags", Config: c.ForbiddenTags},
		).Reads(workflows),
	}
}
