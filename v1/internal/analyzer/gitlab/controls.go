package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/components"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/functions"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/includes"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/mergerequest"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/pipeline"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/project"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/protection"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/control/variables"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func controls(s *configgitlab.Gitlab, capabilities []config.Capability) []check.Control {
	c, m, f, i, p, v, pr, mr, pj := s.Container, s.Components, s.Functions, s.Includes, s.Pipeline, s.Variables, s.Protection, s.MergeRequest, s.Project
	return []check.Control{
		check.NewControl("container", c, container.ForbiddenTags(c.ForbiddenTags), container.AuthorizedSources(c.AuthorizedSources)),
		check.NewControl("components", m, components.AuthorizedSources(m.AuthorizedSources)),
		check.NewControl("functions", f, functions.AuthorizedSources(f.AuthorizedSources)),
		check.NewControl("includes", i, includes.Outdated(i.Outdated, i.ForbiddenVersions), includes.ForbiddenVersions(i.ForbiddenVersions)),
		check.NewControl("pipeline", p,
			pipeline.CollidingRefs(p.CollidingRefs),
			pipeline.DebugTrace(p.DebugTrace),
			pipeline.UnsafeVariableExpansion(p.UnsafeVariableExpansion),
			pipeline.OverriddenVariables(p.OverriddenVariables),
			pipeline.UnverifiedScripts(p.UnverifiedScripts),
			pipeline.DockerInDocker(p.DockerInDocker),
			pipeline.HardcodedJobs(p.HardcodedJobs),
			pipeline.WeakenedSecurityJobs(p.WeakenedSecurityJobs),
			pipeline.RequiredTemplates(p.RequiredTemplates),
			pipeline.RequiredComponents(p.RequiredComponents),
			pipeline.AuthorizedRunners(p.AuthorizedRunners, capabilities),
		),
		check.NewControl("protection", pr, protection.Branches(pr.Branches), protection.Tags(pr.Tags)),
		check.NewControl("merge_request", mr,
			mergerequest.MinimumApprovals(mr.MinimumApprovals),
			mergerequest.ApprovalCoverage(mr.ApprovalCoverage),
			mergerequest.ApprovalSettings(mr.ApprovalSettings),
			mergerequest.MergeSettings(mr.MergeSettings),
		),
		check.NewControl("project", pj, project.MemberQuota(pj.MemberQuota), project.SecurityPolicySource(pj.SecurityPolicySource)),
		check.NewControl("variables", v, variables.Protected(v.Protected), variables.Masked(v.Masked)),
	}
}
