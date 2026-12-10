package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Pipeline struct {
	ExternalRefsMustNotCollide      *ExternalRefsMustNotCollide      `json:"external_refs_must_not_collide,omitzero"`
	MustNotEnableDebugTrace         *MustNotEnableDebugTrace         `json:"must_not_enable_debug_trace,omitzero"`
	MustNotExecuteUnverifiedScripts *MustNotExecuteUnverifiedScripts `json:"must_not_execute_unverified_scripts,omitzero"`
	MustNotUseDockerInDocker        *MustNotUseDockerInDocker        `json:"must_not_use_docker_in_docker,omitzero"`
	SecurityJobsMustNotBeWeakened   *SecurityJobsMustNotBeWeakened   `json:"security_jobs_must_not_be_weakened,omitzero"`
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
