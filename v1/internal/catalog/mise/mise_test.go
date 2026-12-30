package mise

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/catalog"
)

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"config", "lockfile", "versions", "sources", "tasks"}, got)
}

func settingsOf(c catalog.Control) []string {
	var settings []string
	for _, issue := range c.Issues {
		settings = append(settings, issue.Setting)
	}
	return slices.Compact(settings)
}
