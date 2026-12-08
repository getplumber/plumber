package gitlab

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/policy"
	schemagitlab "github.com/getplumber/plumber/v1/internal/schema/gitlab"
)

func TestControls(t *testing.T) {
	t.Parallel()
	def := schemagitlab.Default()
	type want struct {
		controls []policy.Control
	}
	tests := []struct {
		name   string
		schema *schemagitlab.Gitlab
		want   want
	}{
		{
			name:   "default",
			schema: def,
			want: want{controls: []policy.Control{
				{Path: "container.image_must_not_use_forbidden_tags", Config: def.Container.ImageMustNotUseForbiddenTags},
			}},
		},
		{
			name:   "every control turned off",
			schema: &schemagitlab.Gitlab{},
			want:   want{controls: []policy.Control{{Path: "container.image_must_not_use_forbidden_tags"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.controls, controls(tt.schema))
		})
	}
}

// TestControlsCoverSchema checks that controls maps every control of the
// schema, at its JSON path, and that each path has a policy: a control left
// out never runs, and one without a policy finds nothing.
func TestControlsCoverSchema(t *testing.T) {
	t.Parallel()
	def := schemagitlab.Default()
	data, err := json.Marshal(def)
	require.NoError(t, err)
	var groups map[string]map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &groups))
	var want []string
	for group, cs := range groups {
		for name := range cs {
			want = append(want, group+"."+name)
		}
	}
	var got []string
	for _, c := range controls(def) {
		got = append(got, c.Path)
		dir := filepath.FromSlash(strings.ReplaceAll(c.Path, ".", "/"))
		assert.FileExists(t, filepath.Join("..", "..", "policy", "policies", "gitlab", dir, "policy.rego"))
	}
	assert.ElementsMatch(t, want, got)
}
