package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Permissions struct {
	control.Toggle

	MissingPermissions  MissingPermissions  `json:"missing_permissions"`
	WriteAllPermissions WriteAllPermissions `json:"write_all_permissions"`
}

type MissingPermissions struct {
	control.Toggle
}

type WriteAllPermissions struct {
	control.Toggle
}

func defaultPermissions() Permissions {
	return Permissions{
		Enabled: true,
		MissingPermissions: MissingPermissions{
			Enabled: true,
		},
		WriteAllPermissions: WriteAllPermissions{
			Enabled: true,
		},
	}
}

func permissions() control.Control {
	return control.Control{
		Name:        "workflow.permissions",
		Description: "The permissions the workflows give their token.",
		Issues: []control.Issue{
			{
				Code:        "GH-WORKFLOW-PERMISSIONS-1",
				OldCode:     "ISSUE-801",
				Setting:     "missing_permissions",
				Severity:    control.SeverityMedium,
				Title:       "Workflow has no explicit `permissions:` block",
				Fix:         "add permissions: with only what the workflow needs, such as contents: read",
				OWASP:       control.OWASPPipelineAccess,
				CWE:         control.CWE1188,
				Description: "A GitHub Actions workflow declares neither a workflow-level nor per-job `permissions:` block. The runner then falls back to the repository-wide default GITHUB_TOKEN permissions (often `contents: write` or `read-all`), giving every step more authority than it needs. Any compromise (unpinned action, template-injection, cache poisoning) inherits the full default scope.",
				Remediation: "Declare the narrowest permissions explicitly: `permissions: { contents: read }` at the workflow level and widen per-job only when a step needs to push, comment on issues, etc. This enforces the principle of least privilege regardless of the repo default setting.",
				Role:        control.RolePrivilege,
			},
			{
				Code:        "GH-WORKFLOW-PERMISSIONS-2",
				OldCode:     "ISSUE-803",
				Setting:     "write_all_permissions",
				Severity:    control.SeverityHigh,
				Title:       "Excessive workflow permissions",
				Fix:         "give only the permissions that the job needs",
				OWASP:       control.OWASPPipelineAccess,
				CWE:         control.CWE250,
				Description: "A GitHub Actions job's effective permissions block grants `write-all`, giving its GITHUB_TOKEN write access to every API scope regardless of what the job actually needs. Paired with a compromise through injection, dangerous triggers or a malicious action, this amplifies impact to full repository control.",
				Remediation: "Declare the narrowest permissions block that lets the job do its work. Prefer `permissions: { contents: read }` at the workflow level and grant additional scopes only on the jobs that truly need them.",
				Role:        control.RolePrivilege,
			},
		},
	}
}
