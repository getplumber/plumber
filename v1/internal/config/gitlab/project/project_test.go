package project

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestProject(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"protection", "merge_request", "members", "security_policy", "variables", "cache"}, configtest.Keys[Project]())
}

func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	for field, ctl := range reflect.ValueOf(got).Fields() {
		if ctl.Kind() == reflect.Struct {
			assert.True(t, ctl.FieldByName("Enabled").Bool(), "%s is off by default", field.Name)
		}
	}
	got.Protection.Branches.NamePatterns[0] = "changed"
	assert.Equal(t, "main", Default().Protection.Branches.NamePatterns[0], "each call returns new lists")
}
