package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Secrets holds the secrets controls.
type Secrets struct {
	CheckoutMustNotPersistCredentials  *CheckoutMustNotPersistCredentials  `json:"checkout_must_not_persist_credentials,omitzero"`
	ReusableWorkflowsMustNotInherit    *ReusableWorkflowsMustNotInherit    `json:"reusable_workflows_must_not_inherit,omitzero"`
	WorkflowMustNotExportEntireContext *WorkflowMustNotExportEntireContext `json:"workflow_must_not_export_entire_context,omitzero"`
}

// CheckoutMustNotPersistCredentials is the configuration of the control
// secrets.checkout_must_not_persist_credentials. Detects checkout steps that
// persist credentials in .git/config, especially when a later step uploads
// that path into an artifact.
type CheckoutMustNotPersistCredentials struct {
	control.Toggle
}

// ReusableWorkflowsMustNotInherit is the configuration of the control
// secrets.reusable_workflows_must_not_inherit. Detects reusable workflow calls
// made with secrets: inherit, which forwards every secret visible to the
// caller regardless of what the reusable workflow needs.
type ReusableWorkflowsMustNotInherit struct {
	control.Toggle
}

// WorkflowMustNotExportEntireContext is the configuration of the control
// secrets.workflow_must_not_export_entire_context. Flags workflow steps that
// serialize the entire secrets context with toJSON(secrets), exposing every
// secret the job can access.
type WorkflowMustNotExportEntireContext struct {
	control.Toggle
}

// defaultSecrets returns the secrets controls of the built-in default.
func defaultSecrets() Secrets {
	return Secrets{
		CheckoutMustNotPersistCredentials: &CheckoutMustNotPersistCredentials{
			Toggle: control.Toggle{Enabled: true},
		},
		ReusableWorkflowsMustNotInherit: &ReusableWorkflowsMustNotInherit{
			Toggle: control.Toggle{Enabled: true},
		},
		WorkflowMustNotExportEntireContext: &WorkflowMustNotExportEntireContext{
			Toggle: control.Toggle{Enabled: true},
		},
	}
}
