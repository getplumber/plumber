package github

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/repository/protection"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/env"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/jobs"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/permissions"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/run"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/runners"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/secrets"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/services"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/syntax"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/triggers"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/control/workflow/uses"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
	configrepository "github.com/getplumber/plumber/v1/pkg/config/github/repository"
	configworkflow "github.com/getplumber/plumber/v1/pkg/config/github/workflow"
)

func controls(s *configgithub.Github, capabilities []config.Capability) []check.Control {
	return slices.Concat(workflowControls(s.Workflow, capabilities), repositoryControls(s.Repository))
}

func workflowControls(s configworkflow.Workflow, capabilities []config.Capability) []check.Control {
	u := s.Uses
	return []check.Control{
		check.NewControl("workflow.container", s.Container, container.ForbiddenTags(s.Container.ForbiddenTags)),
		check.NewControl("workflow.services", s.Services, services.DockerInDocker(s.Services.DockerInDocker)),
		check.NewControl("workflow.env", s.Env, env.DebugTrace(s.Env.DebugTrace)),
		check.NewControl("workflow.run", s.Run,
			run.ScriptInjection(s.Run.ScriptInjection),
			run.EnvInjection(s.Run.EnvInjection),
			run.UnverifiedScripts(s.Run.UnverifiedScripts),
		),
		check.NewControl("workflow.jobs", s.Jobs, jobs.WeakenedSecurityJobs(s.Jobs.WeakenedSecurityJobs)),
		check.NewControl("workflow.runners", s.Runners, runners.AuthorizedRunners(s.Runners.AuthorizedRunners, capabilities)),
		check.NewControl("workflow.uses", u,
			uses.CollidingRefs(u.CollidingRefs),
			uses.RequiredActions(u.RequiredActions),
			uses.PinnedBySHA(u.PinnedBySHA),
			uses.Archived(u.Archived),
			uses.KnownCVEs(u.KnownCVEs),
			uses.MissingRefs(u.MissingRefs),
			uses.LockfileMissingRefs(u.LockfileMissingRefs),
			uses.AuthorizedSources(u.AuthorizedSources),
			uses.MutableRemoteCode(u.MutableRemoteCode),
		),
		check.NewControl("workflow.secrets", s.Secrets,
			secrets.InheritedSecrets(s.Secrets.InheritedSecrets),
			secrets.PersistedCredentials(s.Secrets.PersistedCredentials),
			secrets.ExportedContext(s.Secrets.ExportedContext),
		),
		check.NewControl("workflow.triggers", s.Triggers,
			triggers.UntrustedCacheWrites(s.Triggers.UntrustedCacheWrites),
			triggers.DangerousTriggers(s.Triggers.DangerousTriggers),
			triggers.UntrustedCheckout(s.Triggers.UntrustedCheckout),
			triggers.UntrustedArtifacts(s.Triggers.UntrustedArtifacts),
		),
		check.NewControl("workflow.permissions", s.Permissions,
			permissions.MissingPermissions(s.Permissions.MissingPermissions),
			permissions.WriteAllPermissions(s.Permissions.WriteAllPermissions),
		),
		check.NewControl("workflow.syntax", s.Syntax, syntax.InvalidWorkflows(s.Syntax.InvalidWorkflows)),
	}
}

func repositoryControls(s configrepository.Repository) []check.Control {
	return []check.Control{
		check.NewControl("repository.protection", s.Protection, protection.Branches(s.Protection.Branches), protection.Tags(s.Protection.Tags)),
	}
}
