package triggers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestUntrustedCheckout(t *testing.T) {
	t.Parallel()
	ck := UntrustedCheckout(configworkflow.UntrustedCheckout{})
	assert.Equal(t, "untrusted_checkout", ck.Name)
	assert.Equal(t, "github.workflow.triggers.untrusted_checkout", ck.Policy)
	assert.Equal(t, need.WithPaths(need.Workflows, need.Imports), ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, untrustedCheckoutInput{Checkouts: []checkout{}}, got)
}
