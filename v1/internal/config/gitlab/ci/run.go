package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Run struct {
	control.Toggle

	AuthorizedFunctions AuthorizedFunctions `json:"authorized_functions"`
}

type AuthorizedFunctions struct {
	control.Toggle

	TrustedFunctions []string `json:"trusted_functions,omitzero"`

	TrustSameGroupFunctions bool `json:"trust_same_group_functions"`
}

func defaultRun() Run {
	return Run{
		Enabled: true,
		AuthorizedFunctions: AuthorizedFunctions{
			Enabled:                 true,
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: true,
		},
	}
}

func run() control.Control {
	return control.Control{
		Name:        "ci.run",
		Description: "The CI/CD functions the jobs run.",
		Issues: []control.Issue{
			{
				Code:        "GL-CI-RUN-1",
				OldCode:     "ISSUE-415",
				Setting:     "authorized_functions",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "Untrusted GitLab CI/CD function reference",
				Fix:         "use a function from a trusted source, or add this one to trusted_functions",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE829,
				Description: "A GitLab CI/CD function (run:/func: step) is referenced from a source that is not trusted: not on an explicit allowlist and not under the scanned project's own namespace (when that trust is enabled). Functions run arbitrary code with the job's full context, the same supply chain exposure as CI/CD components.",
				Remediation: "Reference functions only from a trusted source: add it to .plumber.yaml under gitlab.ci.run.authorized_functions.trusted_functions, or rely on trust_same_group_functions if it already lives in your own namespace.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
