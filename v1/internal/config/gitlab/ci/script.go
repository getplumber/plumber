package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Script struct {
	control.Toggle

	UnsafeVariableExpansion UnsafeVariableExpansion `json:"unsafe_variable_expansion"`
	UnverifiedScripts       UnverifiedScripts       `json:"unverified_scripts"`
}

type UnsafeVariableExpansion struct {
	control.Toggle

	DangerousVariables []string `json:"dangerous_variables,omitzero"`

	AllowedPatterns []string `json:"allowed_patterns,omitzero"`
}

type UnverifiedScripts struct {
	control.Toggle

	TrustedURLs []string `json:"trusted_urls,omitzero"`
}

func defaultScript() Script {
	return Script{
		Enabled: true,
		UnsafeVariableExpansion: UnsafeVariableExpansion{
			Enabled: true,
			DangerousVariables: []string{
				"CI_MERGE_REQUEST_TITLE",
				"CI_MERGE_REQUEST_DESCRIPTION",
				"CI_COMMIT_MESSAGE",
				"CI_COMMIT_TITLE",
				"CI_COMMIT_TAG_MESSAGE",
				"CI_COMMIT_REF_NAME",
				"CI_COMMIT_REF_SLUG",
				"CI_COMMIT_BRANCH",
				"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
				"CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
			},
			AllowedPatterns: []string{},
		},
		UnverifiedScripts: UnverifiedScripts{
			Enabled:     true,
			TrustedURLs: []string{},
		},
	}
}

func script() control.Control {
	return control.Control{
		Name:        "ci.script",
		Description: "The commands the jobs run.",
		Issues: append([]control.Issue{{
			Code:        "GL-CI-SCRIPT-1",
			OldCode:     "ISSUE-204",
			Setting:     "unsafe_variable_expansion",
			Severity:    control.SeverityMedium,
			Title:       "Unsafe variable expansion",
			Fix:         "don't give the variable to a command that reads it as code",
			OWASP:       control.OWASPPoisonedPipeline,
			CWE:         control.CWE78,
			Description: "A dangerous CI variable is expanded in a shell re-interpretation context (eval, sh -c, bash -c, source, etc.). The expanded value is executed as code, enabling command injection if the variable is user-controlled.",
			Remediation: "Avoid passing variables to commands that re-interpret input as shell code. Use the variable in a safe context (e.g. echo, env) or sanitize/allowlist values. Configure dangerous_variables and allowed_patterns in .plumber.yaml under gitlab.ci.script.unsafe_variable_expansion.",
			Role:        control.RoleEntry,
			EntryKind:   control.EntryUntrustedExpression,
		}}, control.UnverifiedScriptsIssues("GL-CI-SCRIPT-2")...),
	}
}
