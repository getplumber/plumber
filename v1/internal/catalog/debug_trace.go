package catalog

func DebugTraceIssues(code string) []Issue {
	return []Issue{
		{
			Code:        code,
			OldCode:     "ISSUE-203",
			Setting:     "debug_trace",
			Severity:    SeverityCritical,
			Title:       "Pipeline enables CI debug trace",
			Fix:         "remove the debug variable, or set it to false",
			OWASP:       OWASPHygiene,
			CWE:         CWE532,
			Description: "The pipeline has CI_DEBUG_TRACE or CI_DEBUG_SERVICES enabled, which exposes all secret variables in the job log output. This is a critical security risk in production pipelines.",
			Remediation: "Remove or set CI_DEBUG_TRACE and CI_DEBUG_SERVICES to 'false' in your .gitlab-ci.yml variables section. These should only be used temporarily for debugging and never committed.",
			Role:        RolePrivilege,
		},
	}
}
