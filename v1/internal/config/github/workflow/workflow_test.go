package workflow

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestWorkflow(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"container", "services", "env", "run", "jobs", "runners", "uses", "secrets", "triggers", "permissions", "syntax"}, configtest.Keys[Workflow]())
}

func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	for field, ctl := range reflect.ValueOf(got).Fields() {
		assert.True(t, ctl.FieldByName("Enabled").Bool(), "%s is off by default", field.Name)
	}
	got.Container.ForbiddenTags.Tags[0] = "changed"
	assert.Equal(t, "latest", Default().Container.ForbiddenTags.Tags[0], "each call returns new lists")
}
