package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtection(t *testing.T) {
	t.Parallel()
	got := Protection(Check{Name: "extra"})
	assert.Equal(t, "protection", got.Name)
	var names []string
	for _, check := range got.Checks {
		names = append(names, check.Name)
	}
	assert.Equal(t, []string{"branches", "tags", "extra"}, names)
}
