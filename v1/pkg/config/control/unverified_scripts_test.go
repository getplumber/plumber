package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnverifiedScriptsIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"ISSUE-411"}, issueCodes(UnverifiedScriptsIssues()))
}
