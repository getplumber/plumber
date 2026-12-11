package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "forbidden_tags", "authorized_sources"}, jsonKeys(t, Container{}))
	assert.Equal(t, []string{"forbidden_tags", "authorized_sources"}, checkNames(container()))
}
