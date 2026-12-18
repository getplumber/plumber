package github

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/policy"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func TestControls(t *testing.T) {
	t.Parallel()
	def := configgithub.Default()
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
				{Name: "container", Checks: []policy.Check{
					{Name: "forbidden_tags", Config: def.Container.ForbiddenTags},
				}, Needs: []policy.Need{workflows}},
			}},
		},
		{
			name:    "every control left out",
			section: &configgithub.Github{},
			want:    want{controls: []policy.Control{{Name: "container", Needs: []policy.Need{workflows}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.controls, controls(tt.section))
		})
	}
}

func TestWorkflows(t *testing.T) {
	t.Parallel()
	assert.Equal(t, policy.Need{Name: "workflows", Paths: []string{"/.github/workflows/*"}, Offline: true}, workflows)
}

func everyCheckOn() *configgithub.Github {
	section := configgithub.Default()
	for _, topic := range reflect.ValueOf(section).Elem().Fields() {
		for _, field := range topic.Fields() {
			field.FieldByName("Enabled").SetBool(true)
		}
	}
	return section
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
	all := controls(everyCheckOn())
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
			section := everyCheckOn()
			require.NoError(t, json.Unmarshal([]byte(tt.off), section))
			assert.ElementsMatch(t, tt.want.checks, checkNames(controls(section)))
		})
	}
}

func TestControlsMatchPolicies(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "policy", "policies", "github")
	var policies []string
	require.NoError(t, fs.WalkDir(os.DirFS(root), ".", func(p string, _ fs.DirEntry, err error) error {
		if err == nil && path.Base(p) == "policy.rego" {
			policies = append(policies, strings.ReplaceAll(path.Dir(p), "/", "."))
		}
		return err
	}))
	assert.ElementsMatch(t, policies, checkNames(controls(everyCheckOn())))
}
