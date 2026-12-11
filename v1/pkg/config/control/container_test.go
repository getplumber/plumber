package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	got := Container(Issue{Code: "extra"})
	assert.Equal(t, "container", got.Name)
	assert.Equal(t, []string{"ISSUE-102", "ISSUE-103", "extra"}, issueCodes(got))
}
