package gitlab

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
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestControls(t *testing.T) {
	t.Parallel()
	def := configgitlab.Default()
	needs := []policy.Need{
		{Name: "pipeline", Offline: true},
		{Name: "variables", Optional: true},
	}
	functions := []policy.Need{{Name: "pipeline", Offline: true}, {Name: "project", Optional: true}}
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
					{Name: "forbidden_tags", Config: def.Container.ForbiddenTags},
					{Name: "authorized_sources", Config: def.Container.AuthorizedSources},
				}, Needs: needs},
				{Name: "functions", Checks: []policy.Check{
					{Name: "authorized_sources", Config: def.Functions.AuthorizedSources},
				}, Needs: functions},
				{Name: "pipeline", Checks: []policy.Check{
					{Name: "colliding_refs", Config: def.Pipeline.CollidingRefs},
					{Name: "debug_trace", Config: def.Pipeline.DebugTrace},
					{Name: "unsafe_variable_expansion", Config: def.Pipeline.UnsafeVariableExpansion},
					{Name: "overridden_variables", Config: def.Pipeline.OverriddenVariables},
					{Name: "docker_in_docker", Config: def.Pipeline.DockerInDocker},
					{Name: "unverified_scripts", Config: def.Pipeline.UnverifiedScripts},
					{Name: "weakened_security_jobs", Config: def.Pipeline.WeakenedSecurityJobs},
				}, Needs: needs},
			}},
		},
		{
			name:    "every control left out",
			section: &configgitlab.Gitlab{},
			want:    want{controls: []policy.Control{{Name: "container", Needs: needs}, {Name: "functions", Needs: functions}, {Name: "pipeline", Needs: needs}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.controls, controls(tt.section))
		})
	}
}

func everyCheckOn() *configgitlab.Gitlab {
	section := configgitlab.Default()
	for _, topic := range reflect.ValueOf(section).Elem().Fields() {
		if topic.Kind() != reflect.Struct {
			continue
		}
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
	root := filepath.Join("..", "..", "policy", "policies", "gitlab")
	var policies []string
	require.NoError(t, fs.WalkDir(os.DirFS(root), ".", func(p string, _ fs.DirEntry, err error) error {
		if err == nil && path.Base(p) == "policy.rego" {
			policies = append(policies, strings.ReplaceAll(path.Dir(p), "/", "."))
		}
		return err
	}))
	assert.ElementsMatch(t, policies, checkNames(controls(everyCheckOn())))
}

func TestRequired(t *testing.T) {
	t.Parallel()
	on := control.Toggle{Enabled: true}
	type want struct {
		requirement requirement
	}
	tests := []struct {
		name   string
		expr   string
		groups [][]string
		want   want
	}{
		{name: "nothing required", want: want{requirement: requirement{Enabled: true, RequiredGroups: [][]string{}}}},
		{name: "groups as written", groups: [][]string{{"a"}}, want: want{requirement: requirement{Enabled: true, RequiredGroups: [][]string{{"a"}}}}},
		{name: "an expression", expr: "a AND (b OR c)", want: want{requirement: requirement{Enabled: true, RequiredGroups: [][]string{{"a", "b"}, {"a", "c"}}}}},
		{name: "an invalid expression fails closed", expr: "a OR", want: want{requirement: requirement{Enabled: true, RequiredGroups: [][]string{{"a OR"}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.requirement, required(on, tt.expr, tt.groups))
		})
	}
}
