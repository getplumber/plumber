package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWeakenedSecurityJobsIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"ISSUE-410"}, issueCodes(WeakenedSecurityJobsIssues()))
}
