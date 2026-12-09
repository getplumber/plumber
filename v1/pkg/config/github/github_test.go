package github

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGithub checks that a topic with no control set is left out of the
// JSON, and that a control sits at its path.
func TestGithub(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	tests := []struct {
		name    string
		section Github
		want    want
	}{
		{name: "no control", want: want{json: `{}`}},
		{
			name:    "one control",
			section: Github{Actions: Actions{MustNotBeArchived: &MustNotBeArchived{}}},
			want:    want{json: `{"actions": {"must_not_be_archived": {"enabled": false}}}`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.section)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}

// jsonKeys returns the keys of v's JSON object.
func jsonKeys(t *testing.T, v any) []string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &m))
	return slices.Collect(maps.Keys(m))
}

// TestDefault checks that Default sets every control, and that each call
// returns new values.
func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	topics := reflect.ValueOf(got).Elem()
	for i := range topics.NumField() {
		topic := topics.Field(i)
		for j := range topic.NumField() {
			assert.False(t, topic.Field(j).IsNil(), "%s.%s has no default", topics.Type().Field(i).Name, topic.Type().Field(j).Name)
		}
	}
	got.Container.ImageMustNotUseForbiddenTags.Tags[0] = "changed"
	assert.Equal(t, "latest", Default().Container.ImageMustNotUseForbiddenTags.Tags[0])
}
