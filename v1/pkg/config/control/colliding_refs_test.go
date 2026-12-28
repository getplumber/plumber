package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCollidingRefsIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"X-1"}, issueCodes(CollidingRefsIssues("X-1")))
}
