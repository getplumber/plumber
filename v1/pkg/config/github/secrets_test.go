package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestSecrets checks the JSON keys of Secrets: each is the name of a
// control, the last part of its path.
func TestSecrets(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Secrets{}), "every control left out")
	assert.ElementsMatch(t, []string{"checkout_must_not_persist_credentials", "reusable_workflows_must_not_inherit", "workflow_must_not_export_entire_context"}, jsonKeys(t, Secrets{CheckoutMustNotPersistCredentials: &CheckoutMustNotPersistCredentials{}, ReusableWorkflowsMustNotInherit: &ReusableWorkflowsMustNotInherit{}, WorkflowMustNotExportEntireContext: &WorkflowMustNotExportEntireContext{}}), "every control set")
}
