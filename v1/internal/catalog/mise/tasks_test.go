package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTasks(t *testing.T) {
	t.Parallel()
	got := tasks()
	assert.Equal(t, "tasks", got.Name)
	assert.Equal(t, []string{"required_tasks"}, settingsOf(got))
}
