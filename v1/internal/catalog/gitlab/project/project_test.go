package project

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
	assert.Equal(t, []string{"project.protection", "project.merge_request", "project.members", "project.security_policy", "project.variables", "project.cache"}, got)
}
