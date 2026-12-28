package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultLockfile(t *testing.T) {
	t.Parallel()
	got := defaultLockfile()
	assert.True(t, got.Enabled)
	assert.True(t, got.Committed.Enabled)
	assert.True(t, got.LockedTools.Enabled)
	assert.True(t, got.Checksums.Enabled)
	assert.Equal(t, Provenance{Enabled: true, Required: []string{}, Trusted: []string{"slsa", "github-attestations", "cosign", "minisign"}}, got.Provenance)
	assert.Equal(t, Platforms{Enabled: true, Required: []string{}}, got.Platforms)
	assert.Equal(t, Format{Enabled: true}, got.Format)
}

func TestLockfile(t *testing.T) {
	t.Parallel()
	got := lockfile()
	assert.Equal(t, "lockfile", got.Name)
	assert.Equal(t, []string{"committed", "locked_tools", "checksums", "provenance", "platforms", "format"}, settingsOf(got))
}
