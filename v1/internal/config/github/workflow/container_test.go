package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "forbidden_tags"}, configtest.Keys[Container]())
}
