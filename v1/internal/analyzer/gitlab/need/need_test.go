package need

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "pipeline", Offline: true}, Pipeline)
	assert.Equal(t, check.Need{Name: "variables"}, Variables)
	assert.Equal(t, check.Need{Name: "project"}, Project)
	assert.Equal(t, check.Need{Name: "refs"}, Refs)
	assert.Equal(t, check.Need{Name: "scripts", Offline: true}, Scripts)
}
