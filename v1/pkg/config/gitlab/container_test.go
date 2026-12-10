package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestContainer checks the JSON keys of Container: each is the name of a
// control, the last part of its path.
func TestContainer(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Container{}), "every control left out")
	assert.ElementsMatch(t, []string{"image_must_not_use_forbidden_tags", "image_must_come_from_authorized_sources"}, jsonKeys(t, Container{ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{}, ImageMustComeFromAuthorizedSources: &ImageMustComeFromAuthorizedSources{}}), "every control set")
}
