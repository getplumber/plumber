package control

type AuthorizedRunners struct {
	Toggle

	AppliesTo RunnerScope `json:"applies_to,omitzero"`

	AuthorizedRunners []AuthorizedRunner `json:"authorized_runners,omitzero"`

	ForbiddenLabels []string `json:"forbidden_labels,omitzero"`

	ForbidGithubOrGitlabHostedRunners bool `json:"forbid_github_or_gitlab_hosted_runners"`
}

type RunnerScope struct {
	Capabilities []string `json:"capabilities,omitzero"`

	AllJobs bool `json:"all_jobs,omitzero"`
}

type AuthorizedRunner struct {
	Labels []string `json:"labels,omitzero"`

	Group string `json:"group,omitempty"`
}

func AuthorizedRunnersIssues(unauthorized, unknown string) []Issue {
	return []Issue{
		{
			Code:        unauthorized,
			OldCode:     "ISSUE-511",
			Setting:     "authorized_runners",
			Severity:    SeverityHigh,
			Convention:  true,
			Title:       "Job runs on a runner that is not authorized",
			Fix:         "use an authorized runner, or add this one to authorized_runners",
			OWASP:       OWASPPipelineAccess,
			Description: "A job the rule applies to (by default a job that reads secrets) asks for a runner outside the authorized list: it satisfies no authorized entry, asks for a forbidden label, or can be picked up by a runner GitHub or GitLab.com operates. Its secrets, signing keys and OIDC tokens then reach infrastructure the organization does not control.",
			Remediation: "Route the job to an authorized runner: on GitLab set its tags:, on GitHub its runs-on: labels or group, to a runner listed in .plumber.yaml under github.workflow.runners.authorized_runners.authorized_runners or gitlab.ci.runners.authorized_runners.authorized_runners, without a forbidden label. If the runner is one of yours, add it to authorized_runners.",
			Role:        RoleHygiene,
		},
		{
			Code:        unknown,
			OldCode:     "ISSUE-512",
			Setting:     "authorized_runners",
			Severity:    SeverityHigh,
			Convention:  true,
			Title:       "Job's runner cannot be known before it runs",
			Fix:         "write the labels of the runner without an expression",
			Description: "A job the rule applies to asks for a runner through an expression (a $VARIABLE in GitLab tags:, an input or variable in GitHub runs-on:), and whether it is authorized depends on the value the expression takes at run time. A variable is exactly how the runner rule would be bypassed.",
			Remediation: "Write the job's runner as literal labels (GitLab tags:, GitHub runs-on:), or keep the expression inside a label an authorized entry covers whatever its value (runs-on=${{ github.run_id }} under runs-on=*). A matrix value is expanded and judged per combination.",
			Role:        RoleHygiene,
		},
	}
}
