package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestJobs(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "hardcoded_jobs", "weakened_security_jobs"}, jsonKeys(t, Jobs{}))
}
