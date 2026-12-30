package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Jobs struct {
	control.Toggle

	WeakenedSecurityJobs WeakenedSecurityJobs `json:"weakened_security_jobs"`
}

type WeakenedSecurityJobs struct {
	control.Toggle

	SecurityJobPatterns []string `json:"security_job_patterns,omitzero"`

	AllowFailureMustBeFalse control.Toggle `json:"allow_failure_must_be_false"`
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
			AllowFailureMustBeFalse: control.Toggle{Enabled: true},
		},
	}
}

func jobs() control.Control {
	return control.Control{
		Name:        "workflow.jobs",
		Description: "Whether the security jobs can still fail the workflow.",
		Issues:      control.WeakenedSecurityJobsIssues("GH-WORKFLOW-JOBS-1"),
	}
}
