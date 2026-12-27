package github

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
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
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
		section *configgithub.Github
		want    []string
	}{
		{
			name:    "default",
			section: configgithub.Default(),
			want: []string{
				"container.forbidden_tags: github.container.forbidden_tags, reads workflows, imports",
				"protection.branches: github.protection.branches, reads branches",
				"protection.tags: github.protection.tags, reads workflows, rulesets, tags",
				"pipeline.colliding_refs: github.pipeline.colliding_refs, reads workflows, imports, revisions, lockfile",
				"pipeline.debug_trace: github.pipeline.debug_trace, reads workflows, imports",
				"pipeline.unverified_scripts: github.pipeline.unverified_scripts, reads workflows, imports",
				"pipeline.docker_in_docker: github.pipeline.docker_in_docker, reads workflows, imports",
				"pipeline.weakened_security_jobs: github.pipeline.weakened_security_jobs, reads workflows, imports",
				"actions.pinned_by_sha: github.actions.pinned_by_sha, reads workflows, imports, revisions, lockfile",
				"actions.authorized_sources: github.actions.authorized_sources, reads workflows, imports, repositories",
				"actions.archived: github.actions.archived, reads workflows, imports, repositories",
				"actions.missing_refs: github.actions.missing_refs, reads workflows, imports, revisions",
				"actions.lockfile_missing_refs: github.actions.lockfile_missing_refs, reads workflows, imports, lockfile",
				"actions.known_cves: github.actions.known_cves, reads workflows, imports, advisories",
				"actions.mutable_remote_code: github.actions.mutable_remote_code, reads workflows, imports, sources",
				"secrets.persisted_credentials: github.secrets.persisted_credentials, reads workflows, imports",
				"secrets.inherited_secrets: github.secrets.inherited_secrets, reads workflows, imports",
				"secrets.exported_context: github.secrets.exported_context, reads workflows, imports",
				"workflow.script_injection: github.workflow.script_injection, reads workflows, imports",
				"workflow.env_injection: github.workflow.env_injection, reads workflows, imports",
				"workflow.dangerous_triggers: github.workflow.dangerous_triggers, reads workflows, imports",
				"workflow.untrusted_checkout: github.workflow.untrusted_checkout, reads workflows, imports",
				"workflow.untrusted_cache_writes: github.workflow.untrusted_cache_writes, reads workflows, imports",
				"workflow.missing_permissions: github.workflow.missing_permissions, reads workflows",
				"workflow.write_all_permissions: github.workflow.write_all_permissions, reads workflows",
				"workflow.invalid_workflows: github.workflow.invalid_workflows, reads workflows",
			},
		},
		{name: "every control left out", section: &configgithub.Github{}},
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

func everyCheckOn() *configgithub.Github {
	section := configgithub.Default()
	for _, topic := range reflect.ValueOf(section).Elem().Fields() {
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
