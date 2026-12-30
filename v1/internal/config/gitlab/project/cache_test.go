package project

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestCache(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "separate_caches"}, configtest.Keys[Cache]())
}
