package github

import (
	"slices"

	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type Pipeline struct {
	control.Toggle

	CollidingRefs        CollidingRefs             `json:"colliding_refs"`
	DebugTrace           DebugTrace                `json:"debug_trace"`
	UnverifiedScripts    UnverifiedScripts         `json:"unverified_scripts"`
	DockerInDocker       DockerInDocker            `json:"docker_in_docker"`
	WeakenedSecurityJobs WeakenedSecurityJobs      `json:"weakened_security_jobs"`
	AuthorizedRunners    control.AuthorizedRunners `json:"authorized_runners"`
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
		},
	}
}

func pipeline() control.Control {
	return control.Control{
		Name:        "pipeline",
		Description: "What the jobs run, where they run, how they are configured, and what the pipeline must include.",
		Issues: slices.Concat(
			control.CollidingRefsIssues(),
			control.DebugTraceIssues(),
			control.UnverifiedScriptsIssues(),
			control.DockerInDockerIssues(),
			control.WeakenedSecurityJobsIssues(),
			control.AuthorizedRunnersIssues(),
		),
	}
}
