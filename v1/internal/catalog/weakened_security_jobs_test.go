package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWeakenedSecurityJobsIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"X-1"}, issueCodes(WeakenedSecurityJobsIssues("X-1")))
}
