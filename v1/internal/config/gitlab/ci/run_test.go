package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestRun(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "authorized_functions"}, configtest.Keys[Run]())
}
