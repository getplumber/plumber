package ci

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Jobs struct {
	setting.Toggle

	HardcodedJobs        HardcodedJobs        `json:"hardcoded_jobs"`
	WeakenedSecurityJobs WeakenedSecurityJobs `json:"weakened_security_jobs"`
}

type HardcodedJobs struct {
	setting.Toggle
}

type WeakenedSecurityJobs struct {
	setting.Toggle

	SecurityJobPatterns []string `json:"security_job_patterns,omitzero"`

	AllowFailureMustBeFalse setting.Toggle `json:"allow_failure_must_be_false"`

	RulesMustNotBeRedefined setting.Toggle `json:"rules_must_not_be_redefined"`

	WhenMustNotBeManual setting.Toggle `json:"when_must_not_be_manual"`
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
			RulesMustNotBeRedefined: setting.Toggle{Enabled: true},
			WhenMustNotBeManual:     setting.Toggle{Enabled: true},
		},
	}
}
