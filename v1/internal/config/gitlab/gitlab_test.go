package gitlab

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/config/control"
)

func TestGitlab(t *testing.T) {
	t.Parallel()
	data, err := json.Marshal(Gitlab{})
	require.NoError(t, err)
	var got map[string]map[string]control.Toggle
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, map[string]map[string]control.Toggle{
		"ci":      {"image": {}, "services": {}, "cache": {}, "script": {}, "variables": {}, "jobs": {}, "runners": {}, "include": {}, "run": {}},
		"project": {"protection": {}, "merge_request": {}, "members": {}, "security_policy": {}, "variables": {}, "cache": {}},
	}, got, "the zero section lists every control, turned off")
}

func TestDefault(t *testing.T) {
	t.Parallel()
	off := []string{
		"CI.Runners.AuthorizedRunners",
		"CI.Jobs.HardcodedJobs",
		"CI.Include.RequiredComponents",
		"CI.Include.RequiredTemplates",
		"Project.MergeRequest.MinimumApprovals",
		"Project.MergeRequest.ApprovalCoverage",
		"Project.MergeRequest.ApprovalSettings",
		"Project.MergeRequest.MergeSettings",
		"Project.Members.Quota",
		"Project.SecurityPolicy.Source",
		"Project.Variables.Masked",
	}
	got := Default()
	var gotOff []string
	for groupField, group := range reflect.ValueOf(got).Elem().Fields() {
		for controlField, ctl := range group.Fields() {
			if ctl.Kind() != reflect.Struct {
				continue
			}
			name := groupField.Name + "." + controlField.Name
			assert.True(t, ctl.FieldByName("Enabled").Bool(), "%s is off by default", name)
			for checkField, check := range ctl.Fields() {
				if !checkField.Anonymous && !check.FieldByName("Enabled").Bool() {
					gotOff = append(gotOff, name+"."+checkField.Name)
				}
			}
		}
	}
	assert.ElementsMatch(t, off, gotOff, "checks off by default")
	got.CI.Image.ForbiddenTags.Tags[0] = "changed"
	assert.Equal(t, "latest", Default().CI.Image.ForbiddenTags.Tags[0])
}

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{
		"ci.image", "ci.services", "ci.cache", "ci.script", "ci.variables", "ci.jobs", "ci.runners", "ci.include", "ci.run",
		"project.protection", "project.merge_request", "project.members", "project.security_policy", "project.variables", "project.cache",
	}, got)
}
