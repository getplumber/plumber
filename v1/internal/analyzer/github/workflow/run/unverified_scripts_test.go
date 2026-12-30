package run

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestUnverifiedScripts(t *testing.T) {
	t.Parallel()
	ck := UnverifiedScripts(configworkflow.UnverifiedScripts{TrustedURLs: []string{"a"}})
	assert.Equal(t, "unverified_scripts", ck.Name)
	assert.Equal(t, "github.workflow.run.unverified_scripts", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{Repository: "acme/app"})
	require.NoError(t, err)
	assert.Equal(t, unverifiedScriptsInput{
		Scripts: []document.Script{}, Repository: "acme/app", Config: unverifiedScriptsSettings{TrustedURLs: []string{"a"}},
	}, got)
}
