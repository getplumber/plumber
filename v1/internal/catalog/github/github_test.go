package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{
		"workflow.container", "workflow.services", "workflow.env", "workflow.run", "workflow.jobs", "workflow.runners", "workflow.uses", "workflow.secrets", "workflow.triggers", "workflow.permissions", "workflow.syntax",
		"repository.protection",
	}, got)
}
