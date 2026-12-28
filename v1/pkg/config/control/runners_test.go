package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAuthorizedRunnersIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"ISSUE-511", "ISSUE-512"}, issueCodes(AuthorizedRunnersIssues()))
}
