package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultSources(t *testing.T) {
	t.Parallel()
	got := defaultSources()
	assert.True(t, got.Enabled, "turning one of its checks on is enough")
	off := Trust{Trusted: []string{}}
	assert.Equal(t, []Trust{off, off, off, off}, []Trust{got.Tools, got.Registries, got.Replacements, got.Options})
}
