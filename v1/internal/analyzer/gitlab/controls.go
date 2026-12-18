package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

var (
	pipeline  = policy.Need{Name: "pipeline", Offline: true}
	variables = policy.Need{Name: "variables"}
	project   = policy.Need{Name: "project"}
)

func controls(s *configgitlab.Gitlab) []policy.Control {
	c, f := s.Container, s.Functions
	return []policy.Control{
		policy.NewControl("container", c,
			policy.Check{Name: "forbidden_tags", Config: c.ForbiddenTags},
			policy.Check{Name: "authorized_sources", Config: c.AuthorizedSources},
		).Reads(pipeline, policy.Optional(variables)),
		policy.NewControl("functions", f,
			policy.Check{Name: "authorized_sources", Config: f.AuthorizedSources},
		).Reads(pipeline, policy.Optional(project)),
	}
}
