package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func controls(s *configgitlab.Gitlab) []policy.Control {
	c := s.Container
	return []policy.Control{
		policy.NewControl("container", c,
			policy.Check{Name: "forbidden_tags", Config: c.ForbiddenTags},
			policy.Check{Name: "authorized_sources", Config: c.AuthorizedSources.WithDefaults()},
		),
	}
}
