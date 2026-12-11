package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPipeline(t *testing.T) {
	t.Parallel()
	got := Pipeline(Issue{Code: "extra"})
	assert.Equal(t, "pipeline", got.Name)
	var codes []string
	for _, issue := range got.Issues {
		codes = append(codes, issue.Code)
	}
	assert.Equal(t, []string{"ISSUE-402", "ISSUE-203", "ISSUE-411", "ISSUE-412", "ISSUE-413", "ISSUE-410", "ISSUE-511", "ISSUE-512", "extra"}, codes)
}
