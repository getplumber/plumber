package workflow

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/catalog"
)

func run() catalog.Control {
	return catalog.Control{
		Name:        "workflow.run",
		Description: "The scripts the steps run.",
		Issues: slices.Concat(
			[]catalog.Issue{
				{
					Code:        "GH-WORKFLOW-RUN-1",
					OldCode:     "ISSUE-207",
					Setting:     "script_injection",
					Severity:    catalog.SeverityCritical,
					Title:       "Template injection in workflow script",
					Fix:         "pass the text through an environment variable (env:), and quote it in the script",
					OWASP:       catalog.OWASPPoisonedPipeline,
					CWE:         catalog.CWE78,
					Description: "A GitHub Actions workflow inlines user-controlled template expressions (github.event.*, github.head_ref, ...) directly into a `run:` shell script, or into the `script:` of actions/github-script. The text can also reach the script through the input of a local action or of a reusable workflow. Attacker-controlled values such as PR titles, issue bodies or fork branch names can break out of the intended string and execute arbitrary commands with the job's secrets.",
					Remediation: "Move the template expression into an `env:` binding first, then reference the environment variable from the shell (`\"$TITLE\"`). Shell expansion of a bound variable quotes the value and neutralises injection payloads. In actions/github-script, read `process.env.TITLE`.",
				},
				{
					Code:        "GH-WORKFLOW-RUN-2",
					OldCode:     "ISSUE-209",
					Setting:     "env_injection",
					Severity:    catalog.SeverityHigh,
					Title:       "Untrusted content written to $GITHUB_ENV or $GITHUB_PATH",
					Fix:         "don't write text that a stranger controls to these files",
					OWASP:       catalog.OWASPPoisonedPipeline,
					CWE:         catalog.CWE454,
					Description: "A GitHub Actions `run:` step appends a user-controlled value (PR title, issue body, fork branch name, ...) to `$GITHUB_ENV` or `$GITHUB_PATH`. The appended value becomes an environment variable or PATH entry for every subsequent step in the job. An attacker who controls the value can override existing variables (for example `NODE_OPTIONS=--require=./exfil.js`) or inject a malicious directory at the front of PATH, hijacking any later `npm`, `bash`, etc. invocation and exfiltrating secrets from privileged triggers.",
					Remediation: "Do not write user-controlled values into `$GITHUB_ENV` or `$GITHUB_PATH`. If you must propagate a value derived from user input, bind it through an `env:` block first (`env: { TITLE: ${{ github.event.issue.title }} }`) and validate/escape it before writing, or pass it as a step output instead. Restrict workflows touching these files to non-PR triggers when possible.",
				},
			},
			catalog.UnverifiedScriptsIssues("GH-WORKFLOW-RUN-3"),
		),
	}
}
