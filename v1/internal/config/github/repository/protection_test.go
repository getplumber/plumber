package repository

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestProtection(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "branches", "tags"}, configtest.Keys[Protection]())
}
