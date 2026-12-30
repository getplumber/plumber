package config

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSchemaOf(t *testing.T) {
	t.Parallel()
	type inner struct {
		Enabled bool `json:"enabled"`
	}
	type item struct {
		Name string `json:"name"`
	}
	type root struct {
		inner

		Score   MinScore `json:"score"`
		Items   []item   `json:"items,omitzero"`
		Section *inner   `json:"section"`
		Plain   string
		Skipped string `json:"-"`
		hidden  string
	}
	_ = root{}.hidden
	leafSection := &Schema{Keys: map[string]*Schema{"enabled": nil}, Order: []string{"enabled"}}
	type want struct {
		schema *Schema
	}
	tests := []struct {
		name string
		typ  reflect.Type
		want want
	}{
		{name: "scalar", typ: reflect.TypeFor[string](), want: want{schema: nil}},
		{name: "type that decodes itself", typ: reflect.TypeFor[*MinScore](), want: want{schema: nil}},
		{
			name: "struct",
			typ:  reflect.TypeFor[root](),
			want: want{schema: &Schema{Keys: map[string]*Schema{
				"enabled": nil,
				"score":   nil,
				"items":   {Keys: map[string]*Schema{"name": nil}, Order: []string{"name"}},
				"section": leafSection,
				"Plain":   nil,
			}, Order: []string{"enabled", "score", "items", "section", "Plain"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.schema, schemaOf(tt.typ))
		})
	}
}

func TestFileSchemaOrder(t *testing.T) {
	t.Parallel()
	type want struct {
		prefix []string
	}
	tests := []struct {
		name string
		want want
	}{
		{name: "top level", want: want{prefix: []string{"version", "analyze", "github", "gitlab", "mise", "capabilities"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.prefix, FileSchema().Order[:len(tt.want.prefix)])
		})
	}
}

func TestValidateKeys(t *testing.T) {
	t.Parallel()
	type want struct {
		error string
	}
	tests := []struct {
		name     string
		settings map[string]any
		want     want
	}{
		{name: "known keys", settings: map[string]any{"version": "3.0", "github": map[string]any{"workflow": map[string]any{"container": map[string]any{"enabled": false}}}}},
		{name: "value that decodes itself", settings: map[string]any{"analyze": map[string]any{"min_score": map[string]any{"Whatever": "A"}}}},
		{name: "key in another case", settings: map[string]any{"GitHub": map[string]any{}}, want: want{error: `key "GitHub" must be snake_case: write "github"`}},
		{
			name:     "camelCase key",
			settings: map[string]any{"analyze": map[string]any{"minScore": "A"}},
			want:     want{error: `key "analyze.minScore" must be snake_case: write "min_score"`},
		},
		{
			name:     "near miss",
			settings: map[string]any{"github": map[string]any{"workflow": map[string]any{"container": map[string]any{"enabeld": true}}}},
			want:     want{error: `unknown key "github.workflow.container.enabeld": did you mean "enabled"?`},
		},
		{
			name:     "unknown key",
			settings: map[string]any{"github": map[string]any{"workflow": map[string]any{"container": map[string]any{"not_a_real_option": true}}}},
			want:     want{error: `unknown key "github.workflow.container.not_a_real_option" (valid keys here: enabled, forbidden_tags)`},
		},
		{
			name:     "key in a list item",
			settings: map[string]any{"capabilities": []any{map[string]any{"name": "x"}, map[string]any{"Name": "y"}}},
			want:     want{error: `key "capabilities[1].Name" must be snake_case: write "name"`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateKeys(tt.settings)
			if tt.want.error == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want.error)
		})
	}
}

func TestFoldKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, key, want string
	}{
		{name: "snake_case", key: "fail_warnings", want: "failwarnings"},
		{name: "camelCase", key: "failWarnings", want: "failwarnings"},
		{name: "kebab-case", key: "Fail-Warnings", want: "failwarnings"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, foldKey(tt.key))
		})
	}
}

func TestEditDistance(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, a, b string
		want       int
	}{
		{name: "equal", a: "enabled", b: "enabled", want: 0},
		{name: "swap", a: "enabeld", b: "enabled", want: 2},
		{name: "missing letter", a: "enable", b: "enabled", want: 1},
		{name: "empty", a: "", b: "abc", want: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, editDistance(tt.a, tt.b))
		})
	}
}
