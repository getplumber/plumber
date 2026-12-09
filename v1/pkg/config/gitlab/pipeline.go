package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Pipeline holds the pipeline controls.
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

// ExternalRefsMustNotCollide is the configuration of the control
// pipeline.external_refs_must_not_collide. Flags external CI references pinned
// to a name that exists upstream as both a tag and a branch, since the
// ambiguity can silently switch which revision runs.
type ExternalRefsMustNotCollide struct {
	control.Toggle
}

// MustNotEnableDebugTrace is the configuration of the control
// pipeline.must_not_enable_debug_trace. Detects pipelines that enable CI debug
// tracing, which prints masked variable values into job logs.
type MustNotEnableDebugTrace struct {
	control.Toggle

	// List of CI/CD variable names that must not be set to true; there is no
	// built-in list, so the control asserts nothing until it is set
	// (CI_DEBUG_TRACE and CI_DEBUG_SERVICES are the typical entries).
	ForbiddenVariables []string `json:"forbidden_variables,omitzero"`
}

// MustNotExecuteUnverifiedScripts is the configuration of the control
// pipeline.must_not_execute_unverified_scripts. Detects pipeline jobs that
// execute a script without integrity verification, such as piping a remote
// download directly into a shell.
type MustNotExecuteUnverifiedScripts struct {
	control.Toggle

	// List of URL patterns that should not trigger findings; supports
	// wildcards.
	TrustedURLs []string `json:"trusted_urls,omitzero"`
}

// MustNotUseDockerInDocker is the configuration of the control
// pipeline.must_not_use_docker_in_docker. Flags CI/CD jobs that use a
// Docker-in-Docker service, or that configure it with an insecure,
// TLS-disabled daemon.
type MustNotUseDockerInDocker struct {
	control.Toggle

	// When true, also flags insecure daemon configuration in jobs that use a
	// Docker-in-Docker service.
	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

// SecurityJobsMustNotBeWeakened is the configuration of the control
// pipeline.security_jobs_must_not_be_weakened. Detects security jobs weakened
// by allow_failure, a rules override, or when: manual, any of which can let a
// critical scan be skipped.
type SecurityJobsMustNotBeWeakened struct {
	control.Toggle

	// List of job name patterns considered security jobs; supports wildcards.
	SecurityJobPatterns []string `json:"security_job_patterns,omitzero"`

	// Sub-control toggle requiring allow_failure to be false on matched
	// security jobs.
	AllowFailureMustBeFalse control.Toggle `json:"allow_failure_must_be_false"`

	// Sub-control toggle requiring rules to not be redefined on matched
	// security jobs.
	RulesMustNotBeRedefined control.Toggle `json:"rules_must_not_be_redefined"`

	// Sub-control toggle requiring when to not be set to manual on matched
	// security jobs.
	WhenMustNotBeManual control.Toggle `json:"when_must_not_be_manual"`
}

// MustNotIncludeHardcodedJobs is the configuration of the control
// pipeline.must_not_include_hardcoded_jobs. Flags pipeline jobs defined
// directly in the CI configuration instead of sourced from an approved CI/CD
// component or include.
type MustNotIncludeHardcodedJobs struct {
	control.Toggle
}

// MustNotOverrideJobVariables is the configuration of the control
// pipeline.must_not_override_job_variables. Detects pipeline configuration
// that redefines a CI/CD variable that should only be set in CI/CD Settings.
type MustNotOverrideJobVariables struct {
	control.Toggle

	// List of CI/CD variable names that must not be defined in the pipeline
	// file; they should only be set via GitLab CI/CD Settings > Variables.
	Variables []string `json:"variables,omitzero"`
}

// MustNotUseUnsafeVariableExpansion is the configuration of the control
// pipeline.must_not_use_unsafe_variable_expansion. Detects CI variables
// expanded in a shell re-interpretation context such as eval or sh -c, where
// an attacker-controlled value could execute as code.
type MustNotUseUnsafeVariableExpansion struct {
	control.Toggle

	// List of CI/CD variable names whose values come from user input and
	// should not appear in script blocks susceptible to shell injection.
	DangerousVariables []string `json:"dangerous_variables,omitzero"`

	// List of regex patterns; script lines matching any of them are not
	// flagged even if they contain a dangerous variable.
	AllowedPatterns []string `json:"allowed_patterns,omitzero"`
}

// MustIncludeComponent is the configuration of the control
// pipeline.must_include_component. Verifies that every CI/CD component
// required by the configuration is included in the pipeline and that its job
// keys are not overridden.
type MustIncludeComponent struct {
	control.Toggle

	// Human-readable boolean expression defining required components; supports
	// AND, OR, and parentheses, with AND binding tighter than OR. Mutually
	// exclusive with required_groups.
	Required string `json:"required,omitzero"`

	// Required components in DNF form: outer array is OR, inner array is AND.
	// Mutually exclusive with required.
	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

// MustIncludeTemplate is the configuration of the control
// pipeline.must_include_template. Verifies that every CI/CD template required
// by the configuration is included in the pipeline and that its job keys are
// not overridden.
type MustIncludeTemplate struct {
	control.Toggle

	// Human-readable boolean expression defining required templates; supports
	// AND, OR, and parentheses, with AND binding tighter than OR. Mutually
	// exclusive with required_groups.
	Required string `json:"required,omitzero"`

	// Required templates in DNF form: outer array is OR, inner array is AND.
	// Mutually exclusive with required.
	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

// defaultPipeline returns the pipeline controls of the built-in default.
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
