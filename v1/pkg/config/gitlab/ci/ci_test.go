package ci

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCI(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"image", "services", "cache", "script", "variables", "jobs", "runners", "include", "run"}, jsonKeys(t, CI{}))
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
		if ctl.Kind() == reflect.Struct {
			assert.True(t, ctl.FieldByName("Enabled").Bool(), "%s is off by default", field.Name)
		}
	}
	got.Image.ForbiddenTags.Tags[0] = "changed"
	assert.Equal(t, "latest", Default().Image.ForbiddenTags.Tags[0], "each call returns new lists")
}

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"ci.image", "ci.services", "ci.cache", "ci.script", "ci.variables", "ci.jobs", "ci.runners", "ci.include", "ci.run"}, got)
}
