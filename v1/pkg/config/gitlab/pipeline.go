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

func pipeline() control.Control {
	return control.Pipeline(
		control.CollidingRefs(),
		control.DebugTrace(),
		control.UnverifiedScripts(),
		control.DockerInDocker(),
		control.WeakenedSecurityJobs(),
		control.AuthorizedRunners(),
		control.Check{
			ID:          "CTRL-401",
			Name:        "hardcoded_jobs",
			Title:       "Pipeline must not include hardcoded jobs",
			Description: "Flags pipeline jobs defined directly in the CI configuration instead of sourced from an approved CI/CD component or include.",
			Issues: []control.Issue{
				{
					Code:        "ISSUE-401",
					Severity:    control.SeverityMedium,
					Title:       "Hardcoded job",
					Description: "A job in the pipeline is defined directly in the CI configuration instead of being sourced from a CI/CD component or include. Hardcoded jobs bypass governance and standardization.",
					Remediation: "Replace the hardcoded job with a CI/CD component or an include from an approved catalog. Use 'include:' or 'component:' directives in your .gitlab-ci.yml.",
					Role:        control.RoleHygiene,
				},
			},
		},
		control.Check{
			ID:          "CTRL-205",
			Name:        "overridden_variables",
			Title:       "Pipeline must not override job variables",
			Description: "Detects pipeline configuration that redefines a CI/CD variable that should only be set in CI/CD Settings.",
			Issues: []control.Issue{
				{
					Code:        "ISSUE-205",
					Severity:    control.SeverityHigh,
					Title:       "Job variable overrides controlled variable",
					Description: "A CI/CD variable that should only be set in GitLab CI/CD Settings (as a protected or project-level variable) is redefined in the pipeline configuration. This can neutralize security scanners, disable protections, or alter intended behavior.",
					Remediation: "Remove the variable from .gitlab-ci.yml and set it in GitLab CI/CD Settings > Variables instead. Configure the list of controlled variables in .plumber.yaml under gitlab.pipeline.overridden_variables.variables.",
					Role:        control.RoleGate,
				},
			},
		},
		control.Check{
			ID:          "CTRL-204",
			Name:        "unsafe_variable_expansion",
			Title:       "Pipeline must not use unsafe variable expansion",
			Description: "Detects CI variables expanded in a shell re-interpretation context such as eval or sh -c, where an attacker-controlled value could execute as code.",
			Issues: []control.Issue{
				{
					Code:        "ISSUE-204",
					Severity:    control.SeverityMedium,
					Title:       "Unsafe variable expansion",
					Description: "A dangerous CI variable is expanded in a shell re-interpretation context (eval, sh -c, bash -c, source, etc.). The expanded value is executed as code, enabling command injection if the variable is user-controlled.",
					Remediation: "Avoid passing variables to commands that re-interpret input as shell code. Use the variable in a safe context (e.g. echo, env) or sanitize/allowlist values. Configure dangerous_variables and allowed_patterns in .plumber.yaml under gitlab.pipeline.unsafe_variable_expansion.",
					Role:        control.RoleEntry,
					EntryKind:   control.EntryUntrustedExpression,
				},
			},
		},
		control.Check{
			ID:          "CTRL-408",
			Name:        "required_components",
			Title:       "Pipeline must include required components",
			Description: "Verifies that every CI/CD component required by the configuration is included in the pipeline and that its job keys are not overridden.",
			Issues: []control.Issue{
				{
					Code:        "ISSUE-408",
					Severity:    control.SeverityHigh,
					Title:       "Missing required component",
					Description: "A CI/CD component required by the configuration is not included in the pipeline. This means a mandatory compliance check or security scan is missing.",
					Remediation: "Add the required component to your .gitlab-ci.yml using 'include:' with the component path specified in your .plumber.yaml under gitlab.pipeline.required_components.",
					Role:        control.RoleGate,
				},
				{
					Code:        "ISSUE-409",
					Severity:    control.SeverityMedium,
					Title:       "Forbidden override of required component",
					Description: "A required CI/CD component is included but some of its job keys are overridden locally, which may alter the intended behavior of the compliance check.",
					Remediation: "Remove the local overrides on the component's jobs. If customization is needed, check if the component provides input variables for configuration instead of overriding job keys directly.",
					Role:        control.RoleHygiene,
				},
			},
		},
		control.Check{
			ID:          "CTRL-405",
			Name:        "required_templates",
			Title:       "Pipeline must include required templates",
			Description: "Verifies that every CI/CD template required by the configuration is included in the pipeline and that its job keys are not overridden.",
			Issues: []control.Issue{
				{
					Code:        "ISSUE-405",
					Severity:    control.SeverityHigh,
					Title:       "Missing required template",
					Description: "A CI/CD template required by the configuration is not included in the pipeline. This means a mandatory workflow step is missing.",
					Remediation: "Add the required template to your .gitlab-ci.yml using 'include:' with the template path specified in your .plumber.yaml under gitlab.pipeline.required_templates.",
					Role:        control.RoleGate,
				},
				{
					Code:        "ISSUE-406",
					Severity:    control.SeverityMedium,
					Title:       "Forbidden override of required template",
					Description: "A required CI/CD template is included but some of its job keys are overridden locally, which may alter the intended behavior.",
					Remediation: "Remove the local overrides on the template's jobs. If customization is needed, check if the template provides variables for configuration instead of overriding job keys directly.",
					Role:        control.RoleHygiene,
				},
			},
		},
	)
}
