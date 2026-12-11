package gitlab

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config/control"
)

func TestGitlab(t *testing.T) {
	t.Parallel()
	data, err := json.Marshal(Gitlab{})
	require.NoError(t, err)
	var got map[string]control.Toggle
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, map[string]control.Toggle{"container": {}, "protection": {}, "merge_request": {}, "project": {}, "variables": {}, "pipeline": {}, "includes": {}, "components": {}, "functions": {}}, got, "the zero section lists every topic, turned off")
}

func jsonKeys(t *testing.T, v any) []string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &m))
	return slices.Collect(maps.Keys(m))
}

func TestDefault(t *testing.T) {
	t.Parallel()
	off := []string{
		"MergeRequest.MinimumApprovals",
		"MergeRequest.ApprovalCoverage",
		"MergeRequest.ApprovalSettings",
		"MergeRequest.MergeSettings",
		"Project.MemberQuota",
		"Project.SecurityPolicySource",
		"Variables.Protected",
		"Variables.Masked",
		"Pipeline.AuthorizedRunners",
		"Pipeline.HardcodedJobs",
		"Pipeline.RequiredComponents",
		"Pipeline.RequiredTemplates",
	}
	got := Default()
	var gotOff []string
	topics := reflect.ValueOf(got).Elem()
	for topicField, topic := range topics.Fields() {
		assert.True(t, topic.FieldByName("Enabled").Bool(), "%s is off by default", topicField.Name)
		for checkField, check := range topic.Fields() {
			if !checkField.Anonymous && !check.FieldByName("Enabled").Bool() {
				gotOff = append(gotOff, topicField.Name+"."+checkField.Name)
			}
		}
	}
	assert.ElementsMatch(t, off, gotOff, "checks off by default")
	got.Container.ForbiddenTags.Tags[0] = "changed"
	assert.Equal(t, "latest", Default().Container.ForbiddenTags.Tags[0])
}

func checkNames(c control.Control) []string {
	var names []string
	for _, check := range c.Checks {
		names = append(names, check.Name)
	}
	return names
}

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{"container", "protection", "pipeline", "merge_request", "project", "variables", "includes", "components", "functions"}, got)
}
