package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "forbidden_tags"}, jsonKeys(t, Container{}))
}
