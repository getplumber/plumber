package gitlab

import (
	"slices"

	cicache "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/cache"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/image"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/include"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/jobs"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/run"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/runners"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/script"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/services"
	civariables "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/ci/variables"
	projectcache "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/project/cache"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/project/members"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/project/mergerequest"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/project/protection"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/project/securitypolicy"
	projectvariables "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/project/variables"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
	configci "github.com/getplumber/plumber/v1/pkg/config/gitlab/ci"
	configproject "github.com/getplumber/plumber/v1/pkg/config/gitlab/project"
)

func controls(s *configgitlab.Gitlab, capabilities []config.Capability) []check.Control {
	return slices.Concat(ciControls(s.CI, capabilities), projectControls(s.Project))
}

func ciControls(s configci.CI, capabilities []config.Capability) []check.Control {
	inc := s.Include
	return []check.Control{
		check.NewControl("ci.image", s.Image, image.ForbiddenTags(s.Image.ForbiddenTags), image.AuthorizedSources(s.Image.AuthorizedSources)),
		check.NewControl("ci.services", s.Services, services.DockerInDocker(s.Services.DockerInDocker)),
		check.NewControl("ci.cache", s.Cache, cicache.UnprotectedCaches(s.Cache.UnprotectedCaches)),
		check.NewControl("ci.script", s.Script, script.UnsafeVariableExpansion(s.Script.UnsafeVariableExpansion), script.UnverifiedScripts(s.Script.UnverifiedScripts)),
		check.NewControl("ci.variables", s.Variables, civariables.DebugTrace(s.Variables.DebugTrace), civariables.OverriddenVariables(s.Variables.OverriddenVariables)),
		check.NewControl("ci.jobs", s.Jobs, jobs.HardcodedJobs(s.Jobs.HardcodedJobs), jobs.WeakenedSecurityJobs(s.Jobs.WeakenedSecurityJobs)),
		check.NewControl("ci.runners", s.Runners, runners.AuthorizedRunners(s.Runners.AuthorizedRunners, capabilities)),
		check.NewControl("ci.include", inc,
			include.CollidingRefs(inc.CollidingRefs),
			include.Outdated(inc.Outdated, inc.ForbiddenVersions),
			include.ForbiddenVersions(inc.ForbiddenVersions),
			include.Pinned(inc.Pinned, inc.ForbiddenVersions),
			include.RequiredTemplates(inc.RequiredTemplates),
			include.RequiredComponents(inc.RequiredComponents),
			include.AuthorizedComponents(inc.AuthorizedComponents),
		),
		check.NewControl("ci.run", s.Run, run.AuthorizedFunctions(s.Run.AuthorizedFunctions)),
	}
}

func projectControls(s configproject.Project) []check.Control {
	mr := s.MergeRequest
	return []check.Control{
		check.NewControl("project.protection", s.Protection, protection.Branches(s.Protection.Branches), protection.Tags(s.Protection.Tags)),
		check.NewControl("project.merge_request", mr,
			mergerequest.MinimumApprovals(mr.MinimumApprovals),
			mergerequest.ApprovalCoverage(mr.ApprovalCoverage),
			mergerequest.ApprovalSettings(mr.ApprovalSettings),
			mergerequest.MergeSettings(mr.MergeSettings),
		),
		check.NewControl("project.members", s.Members, members.Quota(s.Members.Quota)),
		check.NewControl("project.security_policy", s.SecurityPolicy, securitypolicy.Source(s.SecurityPolicy.Source)),
		check.NewControl("project.variables", s.Variables, projectvariables.Protected(s.Variables.Protected), projectvariables.Masked(s.Variables.Masked)),
		check.NewControl("project.cache", s.Cache, projectcache.SeparateCaches(s.Cache.SeparateCaches)),
	}
}
