package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTasks(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false}`, jsonOf(t, Tasks{}))
	assert.JSONEq(t, `{"enabled": true, "required": ["lint"]}`, jsonOf(t, Tasks{Enabled: true, Required: []string{"lint"}}))
	assert.Equal(t, Tasks{}, defaultTasks())
	assert.Equal(t, "tasks", tasks().Name)
}
