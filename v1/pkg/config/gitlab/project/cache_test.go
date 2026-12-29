package project

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCache(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "separate_caches"}, jsonKeys(t, Cache{}))
}
