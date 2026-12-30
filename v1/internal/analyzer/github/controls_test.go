package github

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/check/checktest"
	"github.com/getplumber/plumber/v1/internal/config/configtest"
	configgithub "github.com/getplumber/plumber/v1/internal/config/github"
)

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
				"workflow.container.forbidden_tags: github.workflow.container.forbidden_tags, reads workflows, imports",
				"workflow.services.docker_in_docker: github.workflow.services.docker_in_docker, reads workflows, imports",
				"workflow.env.debug_trace: github.workflow.env.debug_trace, reads workflows, imports",
				"workflow.run.script_injection: github.workflow.run.script_injection, reads workflows, imports, environments, workflow states",
				"workflow.run.env_injection: github.workflow.run.env_injection, reads workflows, imports, environments, workflow states",
				"workflow.run.unverified_scripts: github.workflow.run.unverified_scripts, reads workflows, imports",
				"workflow.jobs.weakened_security_jobs: github.workflow.jobs.weakened_security_jobs, reads workflows, imports",
				"workflow.uses.colliding_refs: github.workflow.uses.colliding_refs, reads workflows, imports, revisions, lockfile",
				"workflow.uses.pinned_by_sha: github.workflow.uses.pinned_by_sha, reads workflows, imports, revisions, lockfile",
				"workflow.uses.archived: github.workflow.uses.archived, reads workflows, imports, repositories",
				"workflow.uses.known_cves: github.workflow.uses.known_cves, reads workflows, imports, advisories",
				"workflow.uses.missing_refs: github.workflow.uses.missing_refs, reads workflows, imports, revisions",
				"workflow.uses.lockfile_missing_refs: github.workflow.uses.lockfile_missing_refs, reads workflows, imports, lockfile",
				"workflow.uses.authorized_sources: github.workflow.uses.authorized_sources, reads workflows, imports, repositories",
				"workflow.uses.mutable_remote_code: github.workflow.uses.mutable_remote_code, reads workflows, imports, sources",
				"workflow.secrets.inherited_secrets: github.workflow.secrets.inherited_secrets, reads workflows, imports",
				"workflow.secrets.persisted_credentials: github.workflow.secrets.persisted_credentials, reads workflows, imports",
				"workflow.secrets.exported_context: github.workflow.secrets.exported_context, reads workflows, imports",
				"workflow.triggers.untrusted_cache_writes: github.workflow.triggers.untrusted_cache_writes, reads workflows, imports",
				"workflow.triggers.dangerous_triggers: github.workflow.triggers.dangerous_triggers, reads workflows, imports, environments, workflow states",
				"workflow.triggers.untrusted_checkout: github.workflow.triggers.untrusted_checkout, reads workflows, imports, environments, workflow states",
				"workflow.triggers.untrusted_artifacts: github.workflow.triggers.untrusted_artifacts, reads workflows, imports, environments, workflow states",
				"workflow.permissions.missing_permissions: github.workflow.permissions.missing_permissions, reads workflows",
				"workflow.permissions.write_all_permissions: github.workflow.permissions.write_all_permissions, reads workflows",
				"workflow.syntax.invalid_workflows: github.workflow.syntax.invalid_workflows, reads workflows",
				"repository.protection.branches: github.repository.protection.branches, reads branches",
				"repository.protection.tags: github.repository.protection.tags, reads workflows, rulesets, tags",
			},
		},
		{name: "every control left out", section: &configgithub.Github{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := controls(tt.section, nil)
			assert.Equal(t, "workflow.container", got[0].Name)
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
	all := controls(configtest.EnableAll(configgithub.Default()), nil)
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
			section := configtest.EnableAll(configgithub.Default())
			require.NoError(t, json.Unmarshal([]byte(tt.off), section))
			assert.ElementsMatch(t, tt.want.checks, checktest.Names(controls(section, nil)))
		})
	}
}
