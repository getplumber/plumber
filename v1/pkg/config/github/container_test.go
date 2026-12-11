package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "forbidden_tags"}, jsonKeys(t, Container{}))
	assert.Equal(t, []string{"forbidden_tags"}, checkNames(container()))
}
