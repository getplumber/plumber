package project

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProject(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"protection", "merge_request", "members", "security_policy", "variables", "cache"}, jsonKeys(t, Project{}))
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
	got.Protection.Branches.NamePatterns[0] = "changed"
	assert.Equal(t, "main", Default().Protection.Branches.NamePatterns[0], "each call returns new lists")
}

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"project.protection", "project.merge_request", "project.members", "project.security_policy", "project.variables", "project.cache"}, got)
}
