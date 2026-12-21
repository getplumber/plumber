package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func controls(s *configgitlab.Gitlab) []check.Control {
	c, f, p := s.Container, s.Functions, s.Pipeline
	return []check.Control{
		check.NewControl("container", c, forbiddenTags(c.ForbiddenTags), authorizedSources(c.AuthorizedSources)),
		check.NewControl("functions", f, functionSources(f.AuthorizedSources)),
		check.NewControl("pipeline", p,
			debugTrace(p.DebugTrace),
			unsafeVariableExpansion(p.UnsafeVariableExpansion),
			overriddenVariables(p.OverriddenVariables),
			dockerInDocker(p.DockerInDocker),
		),
	}
}
