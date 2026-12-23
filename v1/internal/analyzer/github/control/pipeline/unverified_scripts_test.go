package pipeline

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func TestUnverifiedScripts(t *testing.T) {
	t.Parallel()
	ck := UnverifiedScripts(configgithub.UnverifiedScripts{TrustedURLs: []string{"a"}})
	assert.Equal(t, "unverified_scripts", ck.Name)
	assert.Equal(t, "github.pipeline.unverified_scripts", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{Repository: "acme/app"})
	require.NoError(t, err)
	assert.Equal(t, unverifiedScriptsInput{
		Scripts: []script{}, Repository: "acme/app", Config: unverifiedScriptsSettings{TrustedURLs: []string{"a"}},
	}, got)
}
