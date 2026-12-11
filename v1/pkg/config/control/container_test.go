package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	got := Container(Check{Name: "extra"})
	assert.Equal(t, "container", got.Name)
	var names []string
	for _, check := range got.Checks {
		names = append(names, check.Name)
	}
	assert.Equal(t, []string{"forbidden_tags", "extra"}, names)
}
