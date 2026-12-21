package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

var (
	pipeline  = check.Need{Name: "pipeline", Offline: true}
	variables = check.Need{Name: "variables"}
)

func controls(s *configgitlab.Gitlab) []check.Control {
	c := s.Container
	return []check.Control{
		check.NewControl("container", c, forbiddenTags(c.ForbiddenTags), authorizedSources(c.AuthorizedSources)),
	}
}
