package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Jobs struct {
	control.Toggle

	HardcodedJobs        HardcodedJobs        `json:"hardcoded_jobs"`
	WeakenedSecurityJobs WeakenedSecurityJobs `json:"weakened_security_jobs"`
}

type HardcodedJobs struct {
	control.Toggle
}

type WeakenedSecurityJobs struct {
	control.Toggle

	SecurityJobPatterns []string `json:"security_job_patterns,omitzero"`

	AllowFailureMustBeFalse control.Toggle `json:"allow_failure_must_be_false"`

	RulesMustNotBeRedefined control.Toggle `json:"rules_must_not_be_redefined"`

	WhenMustNotBeManual control.Toggle `json:"when_must_not_be_manual"`
}

func defaultJobs() Jobs {
	return Jobs{
		Enabled: true,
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
	}
}

func jobs() control.Control {
	return control.Control{
		Name:        "ci.jobs",
		Description: "Where the jobs are defined, and whether the security jobs can still fail the pipeline.",
		Issues: append([]control.Issue{{
			Code:        "GL-CI-JOBS-1",
			OldCode:     "ISSUE-401",
			Setting:     "hardcoded_jobs",
			Severity:    control.SeverityMedium,
			Convention:  true,
			Title:       "Hardcoded job",
			Fix:         "replace the job with a component or an include",
			Description: "A job in the pipeline is defined directly in the CI configuration instead of being sourced from a CI/CD component or include. Hardcoded jobs bypass governance and standardization.",
			Remediation: "Replace the hardcoded job with a CI/CD component or an include from an approved catalog. Use 'include:' or 'component:' directives in your .gitlab-ci.yml.",
			Role:        control.RoleHygiene,
		}}, control.WeakenedSecurityJobsIssues("GL-CI-JOBS-2")...),
	}
}
