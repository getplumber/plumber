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
	c, f, p := s.Container, s.Functions, s.Pipeline
	return []policy.Control{
		policy.NewControl("container", c,
			policy.Check{Name: "forbidden_tags", Config: c.ForbiddenTags},
			policy.Check{Name: "authorized_sources", Config: c.AuthorizedSources},
		).Reads(pipeline, policy.Optional(variables)),
		policy.NewControl("functions", f,
			policy.Check{Name: "authorized_sources", Config: f.AuthorizedSources},
		).Reads(pipeline, policy.Optional(project)),
		policy.NewControl("pipeline", p,
			policy.Check{Name: "debug_trace", Config: p.DebugTrace},
			policy.Check{Name: "unsafe_variable_expansion", Config: p.UnsafeVariableExpansion},
			policy.Check{Name: "overridden_variables", Config: p.OverriddenVariables},
			policy.Check{Name: "docker_in_docker", Config: p.DockerInDocker},
			policy.Check{Name: "unverified_scripts", Config: p.UnverifiedScripts},
			policy.Check{Name: "hardcoded_jobs", Config: p.HardcodedJobs},
			policy.Check{Name: "weakened_security_jobs", Config: p.WeakenedSecurityJobs},
		).Reads(pipeline, policy.Optional(variables)),
	}
}
