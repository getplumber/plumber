package gitlab

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func describe(all []check.Control) []string {
	var out []string
	for _, c := range all {
		for _, ck := range c.Checks {
			var needs []string
			for _, n := range ck.Needs {
				needs = append(needs, n.Name)
			}
			out = append(out, fmt.Sprintf("%s.%s: %s, reads %s", c.Name, ck.Name, ck.Policy, strings.Join(needs, ", ")))
		}
	}
	return out
}

func TestControls(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		section *configgitlab.Gitlab
		want    []string
	}{
		{
			name:    "default",
			section: configgitlab.Default(),
			want: []string{
				"container.forbidden_tags: gitlab.container.forbidden_tags, reads pipeline, variables",
				"container.authorized_sources: gitlab.container.authorized_sources, reads pipeline, variables",
				"components.authorized_sources: gitlab.components.authorized_sources, reads pipeline, project",
				"functions.authorized_sources: gitlab.functions.authorized_sources, reads pipeline, project",
				"includes.outdated: gitlab.includes.outdated, reads pipeline, versions",
				"includes.forbidden_versions: gitlab.includes.forbidden_versions, reads pipeline, project",
				"pipeline.colliding_refs: gitlab.pipeline.colliding_refs, reads pipeline, refs",
				"pipeline.debug_trace: gitlab.pipeline.debug_trace, reads pipeline",
				"pipeline.unsafe_variable_expansion: gitlab.pipeline.unsafe_variable_expansion, reads pipeline",
				"pipeline.overridden_variables: gitlab.pipeline.overridden_variables, reads pipeline",
				"pipeline.unverified_scripts: gitlab.pipeline.unverified_scripts, reads pipeline",
				"pipeline.docker_in_docker: gitlab.pipeline.docker_in_docker, reads pipeline, variables",
				"pipeline.weakened_security_jobs: gitlab.pipeline.weakened_security_jobs, reads pipeline",
				"protection.branches: gitlab.protection.branches, reads branches, protected branches, project",
				"protection.tags: gitlab.protection.tags, reads protected tags, tag list, pipeline",
			},
		},
		{name: "every control left out", section: &configgitlab.Gitlab{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := controls(tt.section, nil)
			assert.Equal(t, "container", got[0].Name)
			assert.Equal(t, tt.want, describe(got))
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

func checkNames(all []check.Control) []string {
	var names []string
	for _, c := range all {
		for _, ck := range c.Checks {
			names = append(names, c.Name+"."+ck.Name)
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
	all := controls(everyCheckOn(), nil)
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
		for _, ck := range c.Checks {
			tests = append(tests, test{
				name: c.Name + "." + ck.Name,
				off:  fmt.Sprintf(`{%q: {%q: {"enabled": false}}}`, c.Name, ck.Name),
				want: without(func(name string) bool { return name == c.Name+"."+ck.Name }),
			})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			section := everyCheckOn()
			require.NoError(t, json.Unmarshal([]byte(tt.off), section))
			assert.ElementsMatch(t, tt.want.checks, checkNames(controls(section, nil)))
		})
	}
}
