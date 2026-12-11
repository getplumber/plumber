package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func controls(s *configgitlab.Gitlab) []policy.Control {
	c := s.Container
	return []policy.Control{
		policy.NewControl("container", c.Enabled,
			policy.Check{Name: "forbidden_tags", Enabled: c.ForbiddenTags.Enabled, Config: c.ForbiddenTags},
		),
	}
}
