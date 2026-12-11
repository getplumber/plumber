package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Pipeline struct {
	control.Toggle

	CollidingRefs        CollidingRefs        `json:"colliding_refs"`
	DebugTrace           DebugTrace           `json:"debug_trace"`
	UnverifiedScripts    UnverifiedScripts    `json:"unverified_scripts"`
	DockerInDocker       DockerInDocker       `json:"docker_in_docker"`
	WeakenedSecurityJobs WeakenedSecurityJobs `json:"weakened_security_jobs"`
	AuthorizedRunners    AuthorizedRunners    `json:"authorized_runners"`
}

type CollidingRefs struct {
	control.Toggle
}

type DebugTrace struct {
	control.Toggle

	ForbiddenVariables []string `json:"forbidden_variables,omitzero"`
}

type UnverifiedScripts struct {
	control.Toggle

	TrustedURLs []string `json:"trusted_urls,omitzero"`
}

type DockerInDocker struct {
	control.Toggle

	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

type WeakenedSecurityJobs struct {
	control.Toggle

	SecurityJobPatterns []string `json:"security_job_patterns,omitzero"`

	AllowFailureMustBeFalse control.Toggle `json:"allow_failure_must_be_false"`

	RulesMustNotBeRedefined control.Toggle `json:"rules_must_not_be_redefined"`

	WhenMustNotBeManual control.Toggle `json:"when_must_not_be_manual"`
}

type AuthorizedRunners struct {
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
		Enabled: true,
		CollidingRefs: CollidingRefs{
			Enabled: true,
		},
		DebugTrace: DebugTrace{
			Enabled:            true,
			ForbiddenVariables: []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"},
		},
		UnverifiedScripts: UnverifiedScripts{
			Enabled:     true,
			TrustedURLs: []string{},
		},
		DockerInDocker: DockerInDocker{
			Enabled:              true,
			DetectInsecureDaemon: true,
		},
		WeakenedSecurityJobs: WeakenedSecurityJobs{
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
	}
}

func pipeline() control.Control {
	return control.Pipeline(
		control.CollidingRefs(),
		control.DebugTrace(),
		control.UnverifiedScripts(),
		control.DockerInDocker(),
		control.WeakenedSecurityJobs(),
		control.AuthorizedRunners(),
	)
}
