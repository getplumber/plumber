package control

func WeakenedSecurityJobsIssues(code string) []Issue {
	return []Issue{
		{
			Code:        code,
			OldCode:     "ISSUE-410",
			Setting:     "weakened_security_jobs",
			Severity:    SeverityCritical,
			Title:       "Security job weakened",
			Fix:         "let the security job run on its own and fail the pipeline",
			OWASP:       OWASPFlowControl,
			Description: "A security job has been weakened, so a critical scan can fail unnoticed or not run at all. On GitHub, the job has continue-on-error: true. On GitLab, it has allow_failure: true, when: manual, or rules overridden with when: never or when: manual.",
			Remediation: "Let security jobs run automatically and fail the pipeline. On GitHub, remove continue-on-error: true. On GitLab, remove allow_failure: true and when: manual, and do not override rules with when: never or when: manual.",
			Role:        RoleGate,
		},
	}
}
