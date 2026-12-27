package github

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/actions"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/pipeline"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/protection"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/secrets"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func controls(s *configgithub.Github, capabilities []config.Capability) []check.Control {
	c, r, p, a, x, w := s.Container, s.Protection, s.Pipeline, s.Actions, s.Secrets, s.Workflow
	return []check.Control{
		check.NewControl("container", c, container.ForbiddenTags(c.ForbiddenTags)),
		check.NewControl("protection", r, protection.Branches(r.Branches), protection.Tags(r.Tags)),
		check.NewControl("pipeline", p,
			pipeline.CollidingRefs(p.CollidingRefs),
			pipeline.DebugTrace(p.DebugTrace),
			pipeline.UnverifiedScripts(p.UnverifiedScripts),
			pipeline.DockerInDocker(p.DockerInDocker),
			pipeline.WeakenedSecurityJobs(p.WeakenedSecurityJobs),
			pipeline.AuthorizedRunners(p.AuthorizedRunners, capabilities),
		),
		check.NewControl("actions", a,
			actions.PinnedBySHA(a.PinnedBySHA),
			actions.AuthorizedSources(a.AuthorizedSources),
			actions.Archived(a.Archived),
			actions.MissingRefs(a.MissingRefs),
			actions.LockfileMissingRefs(a.LockfileMissingRefs),
			actions.KnownCVEs(a.KnownCVEs),
			actions.MutableRemoteCode(a.MutableRemoteCode),
		),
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
