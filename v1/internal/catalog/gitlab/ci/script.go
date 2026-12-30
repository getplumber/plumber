package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func script() catalog.Control {
	return catalog.Control{
		Name:        "ci.script",
		Description: "The commands the jobs run.",
		Issues: append([]catalog.Issue{{
			Code:        "GL-CI-SCRIPT-1",
			OldCode:     "ISSUE-204",
			Setting:     "unsafe_variable_expansion",
			Severity:    catalog.SeverityMedium,
			Title:       "Unsafe variable expansion",
			Fix:         "don't give the variable to a command that reads it as code",
			OWASP:       catalog.OWASPPoisonedPipeline,
			CWE:         catalog.CWE78,
			Description: "A dangerous CI variable is expanded in a shell re-interpretation context (eval, sh -c, bash -c, source, etc.). The expanded value is executed as code, enabling command injection if the variable is user-controlled.",
			Remediation: "Avoid passing variables to commands that re-interpret input as shell code. Use the variable in a safe context (e.g. echo, env) or sanitize/allowlist values. Configure dangerous_variables and allowed_patterns in .plumber.yaml under gitlab.ci.script.unsafe_variable_expansion.",
			Role:        catalog.RoleEntry,
			EntryKind:   catalog.EntryUntrustedExpression,
		}}, catalog.UnverifiedScriptsIssues("GL-CI-SCRIPT-2")...),
	}
}
