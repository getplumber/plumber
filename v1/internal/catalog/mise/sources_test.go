package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSources(t *testing.T) {
	t.Parallel()
	got := sources()
	assert.Equal(t, "sources", got.Name)
	assert.Equal(t, []string{"tools", "registries", "replacements", "options"}, settingsOf(got))
}
