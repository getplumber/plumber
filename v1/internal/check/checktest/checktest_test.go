package checktest

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
)

func controls() []check.Control {
	return []check.Control{
		{Name: "ci.image", Checks: []check.Check{
			{Name: "tags", Policy: "p.tags", Needs: []check.Need{{Name: "pipeline"}, {Name: "variables"}}},
			{Name: "sources", Policy: "p.sources", Needs: []check.Need{{Name: "pipeline"}}},
		}},
		{Name: "ci.empty"},
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"ci.image.tags", "ci.image.sources"}, Names(controls()))
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{
		"ci.image.tags: p.tags, reads pipeline, variables",
		"ci.image.sources: p.sources, reads pipeline",
	}, Describe(controls()))
}
