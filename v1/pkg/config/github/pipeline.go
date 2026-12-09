package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Pipeline holds the pipeline controls.
type Pipeline struct {
	ExternalRefsMustNotCollide      *ExternalRefsMustNotCollide      `json:"external_refs_must_not_collide,omitzero"`
	MustNotEnableDebugTrace         *MustNotEnableDebugTrace         `json:"must_not_enable_debug_trace,omitzero"`
	MustNotExecuteUnverifiedScripts *MustNotExecuteUnverifiedScripts `json:"must_not_execute_unverified_scripts,omitzero"`
	MustNotUseDockerInDocker        *MustNotUseDockerInDocker        `json:"must_not_use_docker_in_docker,omitzero"`
	SecurityJobsMustNotBeWeakened   *SecurityJobsMustNotBeWeakened   `json:"security_jobs_must_not_be_weakened,omitzero"`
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

// defaultPipeline returns the pipeline controls of the built-in default.
func defaultPipeline() Pipeline {
	return Pipeline{
		ExternalRefsMustNotCollide: &ExternalRefsMustNotCollide{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotEnableDebugTrace: &MustNotEnableDebugTrace{
			Toggle:             control.Toggle{Enabled: true},
			ForbiddenVariables: []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"},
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
