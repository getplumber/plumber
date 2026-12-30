package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestJobs(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "hardcoded_jobs", "weakened_security_jobs"}, configtest.Keys[Jobs]())
}
