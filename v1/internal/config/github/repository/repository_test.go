package repository

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"protection"}, jsonKeys(t, Repository{}))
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
	got.Protection.Branches.NamePatterns[0] = "changed"
	assert.Equal(t, "main", Default().Protection.Branches.NamePatterns[0], "each call returns new lists")
}

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"repository.protection"}, got)
}
