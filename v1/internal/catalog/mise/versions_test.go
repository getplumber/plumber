package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVersions(t *testing.T) {
	t.Parallel()
	got := versions()
	assert.Equal(t, "versions", got.Name)
	assert.Equal(t, []string{"forbidden_versions"}, settingsOf(got))
}
