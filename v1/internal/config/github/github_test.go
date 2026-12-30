package github

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/config/control"
)

func TestGithub(t *testing.T) {
	t.Parallel()
	data, err := json.Marshal(Github{})
	require.NoError(t, err)
	var got map[string]map[string]control.Toggle
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, map[string]map[string]control.Toggle{
		"workflow":   {"container": {}, "services": {}, "env": {}, "run": {}, "jobs": {}, "runners": {}, "uses": {}, "secrets": {}, "triggers": {}, "permissions": {}, "syntax": {}},
		"repository": {"protection": {}},
	}, got, "the zero section lists every control, turned off")
}

func TestDefault(t *testing.T) {
	t.Parallel()
	off := []string{"Workflow.Runners.AuthorizedRunners", "Workflow.Uses.RequiredActions"}
	got := Default()
	var gotOff []string
	for groupField, group := range reflect.ValueOf(got).Elem().Fields() {
		for controlField, ctl := range group.Fields() {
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
	got.Workflow.Container.ForbiddenTags.Tags[0] = "changed"
	assert.Equal(t, "latest", Default().Workflow.Container.ForbiddenTags.Tags[0])
}

func TestControls(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range Controls() {
		got = append(got, c.Name)
	}
	assert.Equal(t, []string{
		"workflow.container", "workflow.services", "workflow.env", "workflow.run", "workflow.jobs", "workflow.runners", "workflow.uses", "workflow.secrets", "workflow.triggers", "workflow.permissions", "workflow.syntax",
		"repository.protection",
	}, got)
}
