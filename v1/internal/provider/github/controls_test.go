package github

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func TestControls(t *testing.T) {
	t.Parallel()
	def := configgithub.Default()
	off := configgithub.Default()
	off.Container.ImageMustNotUseForbiddenTags.Toggle = control.Toggle{Enabled: false}
	type want struct {
		controls []policy.Control
	}
	tests := []struct {
		name    string
		section *configgithub.Github
		want    want
	}{
		{
			name:    "default",
			section: def,
			want: want{controls: []policy.Control{
				{Path: "container.image_must_not_use_forbidden_tags", Config: def.Container.ImageMustNotUseForbiddenTags},
			}},
		},
		{
			name:    "every control left out",
			section: &configgithub.Github{},
			want:    want{controls: []policy.Control{{Path: "container.image_must_not_use_forbidden_tags"}}},
		},
		{
			name:    "control turned off",
			section: off,
			want:    want{controls: []policy.Control{{Path: "container.image_must_not_use_forbidden_tags"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.controls, controls(tt.section))
		})
	}
}

// TestControlsMatchPolicies checks that controls maps exactly the controls
// that have a policy, each at a path of the GitHub section of .plumber.yaml:
// a control left out never runs, and one without a policy finds nothing.
func TestControlsMatchPolicies(t *testing.T) {
	t.Parallel()
	data, err := json.Marshal(configgithub.Default())
	require.NoError(t, err)
	var topics map[string]map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &topics))
	root := filepath.Join("..", "..", "policy", "policies", "github")
	var policies []string
	require.NoError(t, fs.WalkDir(os.DirFS(root), ".", func(p string, _ fs.DirEntry, err error) error {
		if err == nil && filepath.Base(p) == "policy.rego" {
			policies = append(policies, strings.ReplaceAll(filepath.Dir(p), "/", "."))
		}
		return err
	}))
	var got []string
	for _, c := range controls(configgithub.Default()) {
		got = append(got, c.Path)
		topic, name, _ := strings.Cut(c.Path, ".")
		assert.Contains(t, topics[topic], name, "%s is not a control of the GitHub section", c.Path)
	}
	assert.ElementsMatch(t, policies, got)
}
