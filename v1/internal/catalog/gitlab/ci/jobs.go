package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func jobs() catalog.Control {
	return catalog.Control{
		Name:        "ci.jobs",
		Description: "Where the jobs are defined, and whether the security jobs can still fail the pipeline.",
		Issues: append([]catalog.Issue{{
			Code:        "GL-CI-JOBS-1",
			OldCode:     "ISSUE-401",
			Setting:     "hardcoded_jobs",
			Severity:    catalog.SeverityMedium,
			Convention:  true,
			Title:       "Hardcoded job",
			Fix:         "replace the job with a component or an include",
			Description: "A job in the pipeline is defined directly in the CI configuration instead of being sourced from a CI/CD component or include. Hardcoded jobs bypass governance and standardization.",
			Remediation: "Replace the hardcoded job with a CI/CD component or an include from an approved catalog. Use 'include:' or 'component:' directives in your .gitlab-ci.yml.",
			Role:        catalog.RoleHygiene,
		}}, catalog.WeakenedSecurityJobsIssues("GL-CI-JOBS-2")...),
	}
}
