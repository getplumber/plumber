package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnverifiedScriptsIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"X-1"}, issueCodes(UnverifiedScriptsIssues("X-1")))
}
