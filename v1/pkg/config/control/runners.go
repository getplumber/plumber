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
