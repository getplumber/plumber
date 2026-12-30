package mise

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/control"
)

func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	assert.False(t, got.Enabled, "the mise block is off by default")
	assert.Equal(t, []string{}, got.ExemptPackages)
	assert.Equal(t, []string{}, got.ExemptPaths)
	got.Versions.ForbiddenVersions.Versions[0] = "changed"
	assert.Equal(t, "latest", Default().Versions.ForbiddenVersions.Versions[0])
}

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"config", "lockfile", "versions", "sources", "tasks"}, got)
}

func settingsOf(c control.Control) []string {
	var settings []string
	for _, issue := range c.Issues {
		settings = append(settings, issue.Setting)
	}
	return slices.Compact(settings)
}
