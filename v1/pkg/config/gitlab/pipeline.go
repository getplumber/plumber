package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Pipeline struct {
	control.Toggle

	CollidingRefs           CollidingRefs           `json:"colliding_refs"`
	DebugTrace              DebugTrace              `json:"debug_trace"`
	UnverifiedScripts       UnverifiedScripts       `json:"unverified_scripts"`
	DockerInDocker          DockerInDocker          `json:"docker_in_docker"`
	WeakenedSecurityJobs    WeakenedSecurityJobs    `json:"weakened_security_jobs"`
	AuthorizedRunners       AuthorizedRunners       `json:"authorized_runners"`
	HardcodedJobs           HardcodedJobs           `json:"hardcoded_jobs"`
	OverriddenVariables     OverriddenVariables     `json:"overridden_variables"`
	UnsafeVariableExpansion UnsafeVariableExpansion `json:"unsafe_variable_expansion"`
	RequiredComponents      RequiredComponents      `json:"required_components"`
	RequiredTemplates       RequiredTemplates       `json:"required_templates"`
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

type HardcodedJobs struct {
	control.Toggle
}

type OverriddenVariables struct {
	control.Toggle

	Variables []string `json:"variables,omitzero"`
}

type UnsafeVariableExpansion struct {
	control.Toggle

	DangerousVariables []string `json:"dangerous_variables,omitzero"`

	AllowedPatterns []string `json:"allowed_patterns,omitzero"`
}

type RequiredComponents struct {
	control.Toggle

	Required string `json:"required,omitzero"`

	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

type RequiredTemplates struct {
	control.Toggle

	Required string `json:"required,omitzero"`

	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

func defaultPipeline() Pipeline {
	return Pipeline{
		Enabled: true,
		CollidingRefs: CollidingRefs{
			Enabled: true,
		},
		DebugTrace: DebugTrace{
			Enabled:            true,
			ForbiddenVariables: []string{"CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"},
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
				"*-sast",
				"secret_detection",
				"container_scanning",
				"*_dependency_scanning",
				"gemnasium-*",
				"dast",
				"dast_*",
				"license_scanning",
			},
			RulesMustNotBeRedefined: control.Toggle{Enabled: true},
			WhenMustNotBeManual:     control.Toggle{Enabled: true},
		},
		AuthorizedRunners: AuthorizedRunners{},
		HardcodedJobs:     HardcodedJobs{},
		OverriddenVariables: OverriddenVariables{
			Enabled: true,
			Variables: []string{
				"SECURE_ANALYZERS_PREFIX",
				"SAST_DISABLED",
				"SAST_EXCLUDED_PATHS",
				"SAST_EXCLUDED_ANALYZERS",
				"SECRET_DETECTION_DISABLED",
				"SECRET_DETECTION_EXCLUDED_PATHS",
				"CONTAINER_SCANNING_DISABLED",
				"DAST_DISABLED",
				"DEPENDENCY_SCANNING_DISABLED",
				"LICENSE_SCANNING_DISABLED",
			},
		},
		UnsafeVariableExpansion: UnsafeVariableExpansion{
			Enabled: true,
			DangerousVariables: []string{
				"CI_MERGE_REQUEST_TITLE",
				"CI_MERGE_REQUEST_DESCRIPTION",
				"CI_COMMIT_MESSAGE",
				"CI_COMMIT_TITLE",
				"CI_COMMIT_TAG_MESSAGE",
				"CI_COMMIT_REF_NAME",
				"CI_COMMIT_REF_SLUG",
				"CI_COMMIT_BRANCH",
				"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
				"CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
			},
			AllowedPatterns: []string{},
		},
		RequiredComponents: RequiredComponents{
			RequiredGroups: [][]string{},
		},
		RequiredTemplates: RequiredTemplates{
			RequiredGroups: [][]string{},
		},
	}
}
