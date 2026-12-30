package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDockerInDockerIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"X-1", "X-2"}, issueCodes(DockerInDockerIssues("X-1", "X-2")))
}
