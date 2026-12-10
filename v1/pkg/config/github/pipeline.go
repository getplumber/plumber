package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Pipeline struct {
	ExternalRefsMustNotCollide      *ExternalRefsMustNotCollide      `json:"external_refs_must_not_collide,omitzero"`
	MustNotEnableDebugTrace         *MustNotEnableDebugTrace         `json:"must_not_enable_debug_trace,omitzero"`
	MustNotExecuteUnverifiedScripts *MustNotExecuteUnverifiedScripts `json:"must_not_execute_unverified_scripts,omitzero"`
	MustNotUseDockerInDocker        *MustNotUseDockerInDocker        `json:"must_not_use_docker_in_docker,omitzero"`
	SecurityJobsMustNotBeWeakened   *SecurityJobsMustNotBeWeakened   `json:"security_jobs_must_not_be_weakened,omitzero"`
	JobsMustRunOnAuthorizedRunners  *JobsMustRunOnAuthorizedRunners  `json:"jobs_must_run_on_authorized_runners,omitzero"`
}

type ExternalRefsMustNotCollide struct {
	control.Toggle
}

type MustNotEnableDebugTrace struct {
	control.Toggle

	ForbiddenVariables []string `json:"forbidden_variables,omitzero"`
}

type MustNotExecuteUnverifiedScripts struct {
	control.Toggle

	TrustedURLs []string `json:"trusted_urls,omitzero"`
}

type MustNotUseDockerInDocker struct {
	control.Toggle

	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

type SecurityJobsMustNotBeWeakened struct {
	control.Toggle

	SecurityJobPatterns []string `json:"security_job_patterns,omitzero"`

	AllowFailureMustBeFalse control.Toggle `json:"allow_failure_must_be_false"`

	RulesMustNotBeRedefined control.Toggle `json:"rules_must_not_be_redefined"`

	WhenMustNotBeManual control.Toggle `json:"when_must_not_be_manual"`
}

type JobsMustRunOnAuthorizedRunners struct {
	control.Toggle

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

func defaultPipeline() Pipeline {
	return Pipeline{
		ExternalRefsMustNotCollide: &ExternalRefsMustNotCollide{
			Enabled: true,
		},
		MustNotEnableDebugTrace: &MustNotEnableDebugTrace{
			Enabled:            true,
			ForbiddenVariables: []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"},
		},
		MustNotExecuteUnverifiedScripts: &MustNotExecuteUnverifiedScripts{
			Enabled:     true,
			TrustedURLs: []string{},
		},
		MustNotUseDockerInDocker: &MustNotUseDockerInDocker{
			Enabled:              true,
			DetectInsecureDaemon: true,
		},
		SecurityJobsMustNotBeWeakened: &SecurityJobsMustNotBeWeakened{
			Enabled: true,
			SecurityJobPatterns: []string{
				"*codeql*",
				"*dependency-review*",
				"*trufflehog*",
				"*gitleaks*",
				"*osv-scanner*",
				"*semgrep*",
				"*trivy*",
				"*snyk*",
				"*-sast",
				"*-sast-*",
				"*-scan",
				"*scan*",
				"*-security",
				"*-security-*",
				"*-audit",
				"*-audit-*",
				"*secret*detect*",
				"*detect*secret*",
			},
			AllowFailureMustBeFalse: control.Toggle{Enabled: true},
			RulesMustNotBeRedefined: control.Toggle{Enabled: true},
			WhenMustNotBeManual:     control.Toggle{Enabled: true},
		},
		JobsMustRunOnAuthorizedRunners: &JobsMustRunOnAuthorizedRunners{},
	}
}
