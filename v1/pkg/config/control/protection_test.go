package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtection(t *testing.T) {
	t.Parallel()
	got := Protection(Issue{Code: "extra"})
	assert.Equal(t, "protection", got.Name)
	var codes []string
	for _, issue := range got.Issues {
		codes = append(codes, issue.Code)
	}
	assert.Equal(t, []string{"ISSUE-501", "ISSUE-505", "ISSUE-510", "extra"}, codes)
}
