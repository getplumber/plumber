package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Secrets struct {
	CheckoutMustNotPersistCredentials  *CheckoutMustNotPersistCredentials  `json:"checkout_must_not_persist_credentials,omitzero"`
	ReusableWorkflowsMustNotInherit    *ReusableWorkflowsMustNotInherit    `json:"reusable_workflows_must_not_inherit,omitzero"`
	WorkflowMustNotExportEntireContext *WorkflowMustNotExportEntireContext `json:"workflow_must_not_export_entire_context,omitzero"`
}

type CheckoutMustNotPersistCredentials struct {
	control.Toggle
}

type ReusableWorkflowsMustNotInherit struct {
	control.Toggle
}

type WorkflowMustNotExportEntireContext struct {
	control.Toggle
}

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
