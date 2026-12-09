package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestContainer checks the JSON keys of Container: each is the name of a
// control, the last part of its path.
func TestContainer(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Container{}), "every control left out")
	assert.ElementsMatch(t, []string{"image_must_not_use_forbidden_tags"}, jsonKeys(t, Container{ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{}}), "every control set")
}
