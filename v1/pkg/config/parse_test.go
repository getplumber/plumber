package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	t.Parallel()
	type want struct {
		change func(c *Config)
		error  string
	}
	const v0 = `this is a v0 configuration: run "plumber config migrate" to rewrite it`
	tests := []struct {
		name     string
		settings map[string]any
		want     want
	}{
		{
			name:     "v1 settings",
			settings: map[string]any{"version": "3.0", "github": map[string]any{"container": map[string]any{"enabled": false}}},
			want:     want{change: func(c *Config) { c.Github.Container.Enabled = false }},
		},
		{name: "only the version", settings: map[string]any{"version": "3.0"}, want: want{change: func(*Config) {}}},
		{name: "no settings", settings: nil, want: want{error: `version is missing (want "3.0")`}},
		{name: "version as a number", settings: map[string]any{"version": 3.0}, want: want{error: `version must be a string: write version: "3.0", in quotes`}},
		{name: "version as a boolean", settings: map[string]any{"version": true}, want: want{error: `version must be a string`}},
		{name: "unsupported version", settings: map[string]any{"version": "4.0"}, want: want{error: `unsupported version "4.0" (want "3.0")`}},
		{name: "v0 version 2.0", settings: map[string]any{"version": "2.0"}, want: want{error: v0}},
		{name: "v0 version 1.0", settings: map[string]any{"version": "1.0"}, want: want{error: v0}},
		{name: "v0 version as a float", settings: map[string]any{"version": 2.0}, want: want{error: v0}},
		{name: "v0 version as an int", settings: map[string]any{"version": 1}, want: want{error: v0}},
		{name: "top-level controls", settings: map[string]any{"version": "3.0", "controls": map[string]any{"a": true}}, want: want{error: v0}},
		{name: "engine", settings: map[string]any{"version": "3.0", "engine": "x"}, want: want{error: v0}},
		{name: "github controls", settings: map[string]any{"github": map[string]any{"controls": map[string]any{"a": true}}}, want: want{error: v0}},
		{name: "gitlab controls", settings: map[string]any{"version": "3.0", "gitlab": map[string]any{"controls": map[string]any{"a": true}}}, want: want{error: v0}},
		{name: "empty top-level controls", settings: map[string]any{"version": "3.0", "controls": map[string]any{}}, want: want{error: v0}},
		{name: "top-level key in another case", settings: map[string]any{"Version": "3.0"}, want: want{error: `key "Version" must be snake_case: write "version"`}},
		{
			name:     "nested key in another case",
			settings: map[string]any{"version": "3.0", "github": map[string]any{"Container": map[string]any{"enabled": false}}},
			want:     want{error: `key "github.Container" must be snake_case: write "container"`},
		},
		{
			name:     "key in a list in another case",
			settings: map[string]any{"version": "3.0", "capabilities": []any{map[string]any{"Name": "x"}}},
			want:     want{error: `key "capabilities[0].Name" must be snake_case: write "name"`},
		},
		{
			name:     "value of the wrong type",
			settings: map[string]any{"version": "3.0", "github": map[string]any{"container": map[string]any{"enabled": "yes"}}},
			want:     want{error: "decode the configuration: json: cannot unmarshal string into Go struct field"},
		},
		{
			name:     "unknown key",
			settings: map[string]any{"version": "3.0", "github": map[string]any{"container": map[string]any{"not_a_real_option": true}}},
			want:     want{error: `unknown key "github.container.not_a_real_option" (valid keys here: enabled, forbidden_tags)`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := New(tt.settings)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			want := Default()
			tt.want.change(want)
			assert.Equal(t, want, got)
		})
	}
}
