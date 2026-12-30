package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestScript(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "unsafe_variable_expansion", "unverified_scripts"}, configtest.Keys[Script]())
}
