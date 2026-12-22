package github

import (
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

var workflows = check.Need{Name: "workflows", Paths: []string{"/" + WorkflowsDir + "/*"}, Offline: true}

func controls(s *configgithub.Github) []check.Control {
	c := s.Container
	return []check.Control{
		check.NewControl("container", c, forbiddenTags(c.ForbiddenTags)),
	}
}
