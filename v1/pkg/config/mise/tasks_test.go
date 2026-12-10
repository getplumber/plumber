package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/pkg/config/control"
)

// TestTasks checks the JSON of Tasks and its default.
func TestTasks(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false}`, jsonOf(t, Tasks{}))
	assert.JSONEq(t, `{"enabled": true, "required": ["lint"]}`, jsonOf(t, Tasks{Toggle: control.Toggle{Enabled: true}, Required: []string{"lint"}}))
	assert.Equal(t, Tasks{}, defaultTasks())
}
