package gitlab

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/check/checktest"
	"github.com/getplumber/plumber/v1/internal/config/configtest"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
)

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
				"ci.image.forbidden_tags: gitlab.ci.image.forbidden_tags, reads pipeline, variables, project, registry address, variable list",
				"ci.image.authorized_sources: gitlab.ci.image.authorized_sources, reads pipeline, variables",
				"ci.services.docker_in_docker: gitlab.ci.services.docker_in_docker, reads pipeline, variables",
				"ci.cache.unprotected_caches: gitlab.ci.cache.unprotected_caches, reads pipeline, variable list",
				"ci.script.unsafe_variable_expansion: gitlab.ci.script.unsafe_variable_expansion, reads pipeline, variable list",
				"ci.script.unverified_scripts: gitlab.ci.script.unverified_scripts, reads pipeline, project, registry address, variable list",
				"ci.variables.debug_trace: gitlab.ci.variables.debug_trace, reads pipeline",
				"ci.variables.overridden_variables: gitlab.ci.variables.overridden_variables, reads pipeline",
				"ci.jobs.weakened_security_jobs: gitlab.ci.jobs.weakened_security_jobs, reads pipeline",
				"ci.include.colliding_refs: gitlab.ci.include.colliding_refs, reads pipeline, refs",
				"ci.include.outdated: gitlab.ci.include.outdated, reads pipeline, versions",
				"ci.include.forbidden_versions: gitlab.ci.include.forbidden_versions, reads pipeline, project, registry address, variable list",
				"ci.include.pinned: gitlab.ci.include.pinned, reads pipeline, project, registry address, variable list",
				"ci.include.authorized_components: gitlab.ci.include.authorized_components, reads pipeline, project",
				"ci.run.authorized_functions: gitlab.ci.run.authorized_functions, reads pipeline, project, registry address",
				"project.protection.branches: gitlab.project.protection.branches, reads branches, protected branches, project",
				"project.protection.tags: gitlab.project.protection.tags, reads protected tags, tag list, pipeline",
				"project.variables.protected: gitlab.project.variables.protected, reads variable list, pipeline",
				"project.cache.separate_caches: gitlab.project.cache.separate_caches, reads cache settings, pipeline, variable list",
			},
		},
		{name: "every control left out", section: &configgitlab.Gitlab{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := controls(tt.section, nil)
			assert.Equal(t, "ci.image", got[0].Name)
			assert.Equal(t, tt.want, checktest.Describe(got))
		})
	}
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
	all := controls(configtest.EnableAll(configgitlab.Default()), nil)
	without := func(off func(name string) bool) want {
		return want{checks: slices.DeleteFunc(checktest.Names(all), off)}
	}
	var tests []test
	for _, c := range all {
		tests = append(tests, test{
			name: c.Name,
			off:  configtest.Disable(c.Name),
			want: without(func(name string) bool { return strings.HasPrefix(name, c.Name+".") }),
		})
		for _, ck := range c.Checks {
			tests = append(tests, test{
				name: c.Name + "." + ck.Name,
				off:  configtest.Disable(c.Name + "." + ck.Name),
				want: without(func(name string) bool { return name == c.Name+"."+ck.Name }),
			})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			section := configtest.EnableAll(configgitlab.Default())
			require.NoError(t, json.Unmarshal([]byte(tt.off), section))
			assert.ElementsMatch(t, tt.want.checks, checktest.Names(controls(section, nil)))
		})
	}
}
