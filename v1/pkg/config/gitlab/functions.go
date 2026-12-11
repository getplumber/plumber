package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Functions struct {
	control.Toggle

	AuthorizedSources FunctionAuthorizedSources `json:"authorized_sources"`
}

type FunctionAuthorizedSources struct {
	control.Toggle

	TrustedFunctions []string `json:"trusted_functions,omitzero"`

	TrustSameGroupFunctions bool `json:"trust_same_group_functions"`
}

func defaultFunctions() Functions {
	return Functions{
		Enabled: true,
		AuthorizedSources: FunctionAuthorizedSources{
			Enabled:                 true,
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: true,
		},
	}
}

func functions() control.Control {
	return control.Control{
		Name:        "functions",
		Description: "Where the CI/CD functions come from.",
		Checks: []control.Check{
			{
				ID:          "CTRL-415",
				Name:        "authorized_sources",
				Title:       "Functions must come from authorized sources",
				Description: "Verifies that every CI/CD function referenced by a job's run: steps comes from a trusted source: an allowlisted pattern or the project's own root namespace on the same GitLab instance.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-415",
						Severity:    control.SeverityHigh,
						Title:       "Untrusted GitLab CI/CD function reference",
						Description: "A GitLab CI/CD function (run:/func: step) is referenced from a source that is not trusted: not on an explicit allowlist and not under the scanned project's own namespace (when that trust is enabled). Functions run arbitrary code with the job's full context, the same supply chain exposure as CI/CD components.",
						Remediation: "Reference functions only from a trusted source: add it to .plumber.yaml under gitlab.functions.authorized_sources.trusted_functions, or rely on trust_same_group_functions if it already lives in your own namespace.",
						Role:        control.RoleHygiene,
					},
				},
			},
		},
	}
}
