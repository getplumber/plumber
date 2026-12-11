package gitlab

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestControls(t *testing.T) {
	t.Parallel()
	def := configgitlab.Default()
	tagsOff := configgitlab.Default()
	tagsOff.Container.ForbiddenTags.Enabled = false
	containerOff := configgitlab.Default()
	containerOff.Container.Enabled = false
	type want struct {
		controls []policy.Control
	}
	tests := []struct {
		name    string
		section *configgitlab.Gitlab
		want    want
	}{
		{
			name:    "default",
			section: def,
			want: want{controls: []policy.Control{
				{Name: "container", Checks: []policy.Check{
					{Name: "forbidden_tags", Enabled: true, Config: def.Container.ForbiddenTags},
				}},
			}},
		},
		{
			name:    "check off",
			section: tagsOff,
			want:    want{controls: []policy.Control{{Name: "container"}}},
		},
		{
			name:    "control off",
			section: containerOff,
			want:    want{controls: []policy.Control{{Name: "container"}}},
		},
		{
			name:    "every control left out",
			section: &configgitlab.Gitlab{},
			want:    want{controls: []policy.Control{{Name: "container"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.controls, controls(tt.section))
		})
	}
}

func everyCheckOn(t *testing.T) *configgitlab.Gitlab {
	t.Helper()
	data, err := json.Marshal(configgitlab.Default())
	require.NoError(t, err)
	var section map[string]any
	require.NoError(t, json.Unmarshal(data, &section))
	turnOn(section)
	data, err = json.Marshal(section)
	require.NoError(t, err)
	var on configgitlab.Gitlab
	require.NoError(t, json.Unmarshal(data, &on))
	return &on
}

func turnOn(section map[string]any) {
	for key, value := range section {
		if key == "enabled" {
			section[key] = true
		}
		if nested, ok := value.(map[string]any); ok {
			turnOn(nested)
		}
	}
}

func checkNames(all []policy.Control) []string {
	var names []string
	for _, c := range all {
		for _, check := range c.Checks {
			names = append(names, c.Name+"."+check.Name)
		}
	}
	return names
}

func TestControlsFollowEnabled(t *testing.T) {
	t.Parallel()
	type want struct {
		checks []string
	}
	type test struct {
		name string
		off  string
		want want
	}
	all := controls(everyCheckOn(t))
	without := func(off func(name string) bool) want {
		return want{checks: slices.DeleteFunc(checkNames(all), off)}
	}
	var tests []test
	for _, c := range all {
		tests = append(tests, test{
			name: c.Name,
			off:  fmt.Sprintf(`{%q: {"enabled": false}}`, c.Name),
			want: without(func(name string) bool { return strings.HasPrefix(name, c.Name+".") }),
		})
		for _, check := range c.Checks {
			tests = append(tests, test{
				name: c.Name + "." + check.Name,
				off:  fmt.Sprintf(`{%q: {%q: {"enabled": false}}}`, c.Name, check.Name),
				want: without(func(name string) bool { return name == c.Name+"."+check.Name }),
			})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			section := everyCheckOn(t)
			require.NoError(t, json.Unmarshal([]byte(tt.off), section))
			assert.ElementsMatch(t, tt.want.checks, checkNames(controls(section)))
		})
	}
}

func TestControlsMatchPolicies(t *testing.T) {
	t.Parallel()
	section := everyCheckOn(t)
	data, err := json.Marshal(section)
	require.NoError(t, err)
	var topics map[string]map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &topics))
	root := filepath.Join("..", "..", "policy", "policies", "gitlab")
	var policies []string
	require.NoError(t, fs.WalkDir(os.DirFS(root), ".", func(p string, _ fs.DirEntry, err error) error {
		if err == nil && path.Base(p) == "policy.rego" {
			policies = append(policies, strings.ReplaceAll(path.Dir(p), "/", "."))
		}
		return err
	}))
	got := checkNames(controls(section))
	for _, name := range got {
		topic, check, _ := strings.Cut(name, ".")
		assert.Contains(t, topics[topic], check, "%s is not a check of the GitLab section", name)
	}
	assert.ElementsMatch(t, policies, got)
}
