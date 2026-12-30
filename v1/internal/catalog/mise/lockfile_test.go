package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLockfile(t *testing.T) {
	t.Parallel()
	got := lockfile()
	assert.Equal(t, "lockfile", got.Name)
	assert.Equal(t, []string{"committed", "locked_tools", "checksums", "provenance", "platforms", "format"}, settingsOf(got))
}
