package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAuthorizedRunnersIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"X-1", "X-2"}, issueCodes(AuthorizedRunnersIssues("X-1", "X-2")))
}
