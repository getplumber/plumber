package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScript(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "unsafe_variable_expansion", "unverified_scripts"}, jsonKeys(t, Script{}))
}
