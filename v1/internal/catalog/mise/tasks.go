package mise

import "github.com/getplumber/plumber/v1/internal/catalog"

func tasks() catalog.Control {
	return catalog.Control{
		Name:        "tasks",
		Description: "The tasks the mise projects declare.",
		Issues: []catalog.Issue{
			{
				Code:        "MISE-TASKS-1",
				OldCode:     "ISSUE-1017",
				Setting:     "required_tasks",
				Severity:    catalog.SeverityMedium,
				Convention:  true,
				Title:       "mise: a project misses required tasks",
				Fix:         "add the missing tasks to mise.toml",
				Description: "A mise project (a directory holding a mise config) does not declare the tasks `mise.tasks.required_tasks.required` asks for. When CI runs `mise run <task>`, the tasks the organization expects (lint, test, a security scan) are the steps that actually run, so a project without them skips those steps. Tasks count from `[tasks]` tables, TOML task files, executable files of the task directories, and parent directories, as `mise run` sees them. Tasks from a remote (`git::`, `oci::`, `zip::`) or templated include are not read, so they never satisfy the requirement.",
				Remediation: "Declare the missing tasks in the project's `mise.toml` (`[tasks.lint]`) or as executable files in `mise-tasks/`, or list the project's path in `mise.exempt_paths` if it is not meant to run them.",
				Role:        catalog.RoleHygiene,
			},
		},
	}
}
