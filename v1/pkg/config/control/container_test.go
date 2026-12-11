package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	got := Container(Issue{Code: "extra"})
	assert.Equal(t, "container", got.Name)
	var codes []string
	for _, issue := range got.Issues {
		codes = append(codes, issue.Code)
	}
	assert.Equal(t, []string{"ISSUE-102", "ISSUE-103", "extra"}, codes)
}
