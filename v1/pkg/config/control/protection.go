package control

func Protection(extra ...Check) Control {
	return Control{
		ID:          "CTRL-500",
		Name:        "protection",
		Description: "The protection of branches and tags in the project settings.",
		Checks: append([]Check{
			protectedBranches(),
			protectedTags(),
		}, extra...),
	}
}

func protectedBranches() Check {
	return Check{
		Name:        "branches",
		Title:       "Branch must be protected",
		Description: "Verifies that the analyzed branch is protected and that the protection settings are compliant: direct pushes and force pushes blocked, access levels tight enough, and code owner approval enforced where required.",
		Issues: []Issue{
			{
				Code:        "ISSUE-501",
				Severity:    SeverityCritical,
				Title:       "Branch protection missing",
				Description: "A branch that should be protected according to the configuration has no protection rules. Unprotected branches allow direct pushes and force pushes, bypassing code review.",
				Remediation: "Enable branch protection in GitLab: Settings > Repository > Protected Branches. Add the branch with appropriate access levels for push and merge.",
				Role:        RoleGate,
			},
			{
				Code:        "ISSUE-505",
				Severity:    SeverityHigh,
				Title:       "Branch protection configuration not compliant",
				Description: "A protected branch does not meet the required protection settings (e.g., force push allowed, access levels too permissive, code owner approval not required).",
				Remediation: "Update branch protection settings in GitLab: Settings > Repository > Protected Branches. Ensure force push is disabled, access levels meet the minimum, and code owner approval is required per your .plumber.yaml configuration.",
				Role:        RoleGate,
			},
		},
	}
}

func protectedTags() Check {
	return Check{
		Name:        "tags",
		Title:       "Tag must be protected",
		Description: "Verifies that release tag patterns in use (configured ones and those workflows trigger on) are protected: tag updates and deletions blocked and tag creation restricted.",
		Issues: []Issue{
			{
				Code:        "ISSUE-510",
				Severity:    SeverityCritical,
				Title:       "Tag pattern not protected",
				Description: "Tags in use (all tags by default, or the configured patterns) are not fully protected: anyone with push access can move, delete or create a release tag, and ship code that consumers pinned to that tag, or that a tag-triggered release workflow publishes, without review.",
				Remediation: "Protect all tags with one rule. On GitLab: Settings > Repository > Protected tags, add `*` with Maintainers (or a narrower set) allowed to create. On GitHub: Settings > Rulesets > Rulesets, add an active tag ruleset targeting All tags with Restrict creations, Restrict updates and Restrict deletions, and grant your release automation a bypass. With protection.tags.name_patterns set, in the github or gitlab section of .plumber.yaml, target those patterns instead.",
				Role:        RoleGate,
			},
		},
	}
}
