package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Jobs struct {
	setting.Toggle

	WeakenedSecurityJobs WeakenedSecurityJobs `json:"weakened_security_jobs"`
}

type WeakenedSecurityJobs struct {
	setting.Toggle

	SecurityJobPatterns []string `json:"security_job_patterns,omitzero"`

	AllowFailureMustBeFalse setting.Toggle `json:"allow_failure_must_be_false"`
}

func defaultJobs() Jobs {
	return Jobs{
		Enabled: true,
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
			AllowFailureMustBeFalse: setting.Toggle{Enabled: true},
		},
	}
}
