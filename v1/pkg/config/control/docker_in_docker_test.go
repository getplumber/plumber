package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDockerInDockerIssues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"ISSUE-412", "ISSUE-413"}, issueCodes(DockerInDockerIssues()))
}
