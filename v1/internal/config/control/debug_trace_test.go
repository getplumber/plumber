package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDebugTraceIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"X-1"}, issueCodes(DebugTraceIssues("X-1")))
}
