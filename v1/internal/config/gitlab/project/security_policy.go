package project

import "github.com/getplumber/plumber/v1/internal/config/control"

type SecurityPolicy struct {
	control.Toggle

	Source SecurityPolicySource `json:"source"`
}

type SecurityPolicySource struct {
	control.Toggle

	ExpectedProjectID *int `json:"expected_project_id,omitzero"`

	ExpectedProjectPath *string `json:"expected_project_path,omitzero"`
}

func defaultSecurityPolicy() SecurityPolicy {
	return SecurityPolicy{Enabled: true}
}

func securityPolicy() control.Control {
	return control.Control{
		Name:        "project.security_policy",
		Description: "The security policy project linked to the project.",
		Issues: []control.Issue{
			{
				Code:         "GL-PROJECT-SECURITY-POLICY-1",
				OldCode:      "ISSUE-601",
				Setting:      "source",
				RequiresTier: control.TierUltimate,
				Severity:     control.SeverityCritical,
				Convention:   true,
				Title:        "Missing security policy source on project",
				Fix:          "link the security policy project in the settings of the project",
				Description:  "The project does not directly link the expected GitLab security policy project (none is linked, or a different one than the configured expectation). This checks the project's own link only, so a security policy source inherited from a parent group is not detected.",
				Remediation:  "Link the expected security policy project in Settings > Security & Compliance > Policies (or set it via the API). If your policies are enforced at a parent group and inherited, this project-scoped check will not see them, so link at the project level too or turn this check off. Security policies require GitLab Ultimate.",
				Role:         control.RoleGate,
			},
		},
	}
}
