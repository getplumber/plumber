package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Pipeline struct {
	ExternalRefsMustNotCollide        *ExternalRefsMustNotCollide        `json:"external_refs_must_not_collide,omitzero"`
	MustNotEnableDebugTrace           *MustNotEnableDebugTrace           `json:"must_not_enable_debug_trace,omitzero"`
	MustNotExecuteUnverifiedScripts   *MustNotExecuteUnverifiedScripts   `json:"must_not_execute_unverified_scripts,omitzero"`
	MustNotUseDockerInDocker          *MustNotUseDockerInDocker          `json:"must_not_use_docker_in_docker,omitzero"`
	SecurityJobsMustNotBeWeakened     *SecurityJobsMustNotBeWeakened     `json:"security_jobs_must_not_be_weakened,omitzero"`
	MustNotIncludeHardcodedJobs       *MustNotIncludeHardcodedJobs       `json:"must_not_include_hardcoded_jobs,omitzero"`
	MustNotOverrideJobVariables       *MustNotOverrideJobVariables       `json:"must_not_override_job_variables,omitzero"`
	MustNotUseUnsafeVariableExpansion *MustNotUseUnsafeVariableExpansion `json:"must_not_use_unsafe_variable_expansion,omitzero"`
	MustIncludeComponent              *MustIncludeComponent              `json:"must_include_component,omitzero"`
	MustIncludeTemplate               *MustIncludeTemplate               `json:"must_include_template,omitzero"`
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

type MustNotIncludeHardcodedJobs struct {
	control.Toggle
}

type MustNotOverrideJobVariables struct {
	control.Toggle

	Variables []string `json:"variables,omitzero"`
}

type MustNotUseUnsafeVariableExpansion struct {
	control.Toggle

	DangerousVariables []string `json:"dangerous_variables,omitzero"`

	AllowedPatterns []string `json:"allowed_patterns,omitzero"`
}

type MustIncludeComponent struct {
	control.Toggle

	Required string `json:"required,omitzero"`

	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

type MustIncludeTemplate struct {
	control.Toggle

	Required string `json:"required,omitzero"`

	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

func defaultPipeline() Pipeline {
	return Pipeline{
		ExternalRefsMustNotCollide: &ExternalRefsMustNotCollide{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotEnableDebugTrace: &MustNotEnableDebugTrace{
			Toggle:             control.Toggle{Enabled: true},
			ForbiddenVariables: []string{"CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"},
		},
		MustNotExecuteUnverifiedScripts: &MustNotExecuteUnverifiedScripts{
			Toggle:      control.Toggle{Enabled: true},
			TrustedURLs: []string{},
		},
		MustNotUseDockerInDocker: &MustNotUseDockerInDocker{
			Toggle:               control.Toggle{Enabled: true},
			DetectInsecureDaemon: true,
		},
		SecurityJobsMustNotBeWeakened: &SecurityJobsMustNotBeWeakened{
			Toggle: control.Toggle{Enabled: true},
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
		MustNotIncludeHardcodedJobs: &MustNotIncludeHardcodedJobs{},
		MustNotOverrideJobVariables: &MustNotOverrideJobVariables{
			Toggle: control.Toggle{Enabled: true},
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
		MustNotUseUnsafeVariableExpansion: &MustNotUseUnsafeVariableExpansion{
			Toggle: control.Toggle{Enabled: true},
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
		MustIncludeComponent: &MustIncludeComponent{
			RequiredGroups: [][]string{},
		},
		MustIncludeTemplate: &MustIncludeTemplate{
			RequiredGroups: [][]string{},
		},
	}
}
