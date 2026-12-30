package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Syntax struct {
	control.Toggle

	InvalidWorkflows InvalidWorkflows `json:"invalid_workflows"`
}

type InvalidWorkflows struct {
	control.Toggle
}

func defaultSyntax() Syntax {
	return Syntax{
		Enabled: true,
		InvalidWorkflows: InvalidWorkflows{
			Enabled: true,
		},
	}
}

func syntax() control.Control {
	return control.Control{
		Name:        "workflow.syntax",
		Description: "Whether GitHub can read the workflows.",
		Issues: []control.Issue{
			{
				Code:        "GH-WORKFLOW-SYNTAX-1",
				OldCode:     "ISSUE-423",
				Setting:     "invalid_workflows",
				Severity:    control.SeverityLow,
				Convention:  true,
				Title:       "Workflow file is not valid",
				Fix:         "fix the error that GitHub shows for this file in the Actions tab",
				Description: "A file under `.github/workflows` cannot be parsed as a workflow by Plumber's own parser (an undefined YAML anchor, a tab-indented block, a duplicate key, a syntax error). GitHub shows a workflow file it cannot read as invalid on the Actions tab and does not run it, so whatever that workflow was meant to do, a test, a security scan, a release gate, never happens, and nothing else in the repository notices. Only a YAML parse failure is reported: a well-formed file GitHub still rejects on its own schema checks, such as a job without runs-on, is out of scope.",
				Remediation: "Open the Actions tab, read the error GitHub reports for the file, and fix it: define a YAML anchor in the same file before using it, or inline the block; GitHub Actions resolves anchors only within one file. Then confirm the workflow appears without the invalid-workflow banner.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
