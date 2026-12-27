package github

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/secrets"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func controls(s *configgithub.Github) []check.Control {
	c, x, w := s.Container, s.Secrets, s.Workflow
	return []check.Control{
		check.NewControl("container", c, container.ForbiddenTags(c.ForbiddenTags)),
		check.NewControl("secrets", x,
			secrets.PersistedCredentials(x.PersistedCredentials),
			secrets.InheritedSecrets(x.InheritedSecrets),
			secrets.ExportedContext(x.ExportedContext),
		),
		check.NewControl("workflow", w,
			workflow.ScriptInjection(w.ScriptInjection),
			workflow.EnvInjection(w.EnvInjection),
			workflow.DangerousTriggers(w.DangerousTriggers),
			workflow.UntrustedCheckout(w.UntrustedCheckout),
			workflow.UntrustedCacheWrites(w.UntrustedCacheWrites),
			workflow.MissingPermissions(w.MissingPermissions),
			workflow.WriteAllPermissions(w.WriteAllPermissions),
			workflow.RequiredActions(w.RequiredActions),
			workflow.InvalidWorkflows(w.InvalidWorkflows),
		),
	}
}
