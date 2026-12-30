package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func run() catalog.Control {
	return catalog.Control{
		Name:        "ci.run",
		Description: "The CI/CD functions the jobs run.",
		Issues: []catalog.Issue{
			{
				Code:        "GL-CI-RUN-1",
				OldCode:     "ISSUE-415",
				Setting:     "authorized_functions",
				Severity:    catalog.SeverityHigh,
				Convention:  true,
				Title:       "Untrusted GitLab CI/CD function reference",
				Fix:         "use a function from a trusted source, or add this one to trusted_functions",
				OWASP:       catalog.OWASPDependencyChain,
				CWE:         catalog.CWE829,
				Description: "A GitLab CI/CD function (run:/func: step) is referenced from a source that is not trusted: not on an explicit allowlist and not under the scanned project's own namespace (when that trust is enabled). Functions run arbitrary code with the job's full context, the same supply chain exposure as CI/CD components.",
				Remediation: "Reference functions only from a trusted source: add it to .plumber.yaml under gitlab.ci.run.authorized_functions.trusted_functions, or rely on trust_same_group_functions if it already lives in your own namespace.",
				Role:        catalog.RoleHygiene,
			},
		},
	}
}
