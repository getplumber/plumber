package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCache(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "unprotected_caches"}, jsonKeys(t, Cache{}))
}
