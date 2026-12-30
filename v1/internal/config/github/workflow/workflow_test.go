package workflow

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWorkflow(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"container", "services", "env", "run", "jobs", "runners", "uses", "secrets", "triggers", "permissions", "syntax"}, jsonKeys(t, Workflow{}))
}

func jsonKeys(t *testing.T, v any) []string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &m))
	return slices.Collect(maps.Keys(m))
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

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"workflow.container", "workflow.services", "workflow.env", "workflow.run", "workflow.jobs", "workflow.runners", "workflow.uses", "workflow.secrets", "workflow.triggers", "workflow.permissions", "workflow.syntax"}, got)
}
