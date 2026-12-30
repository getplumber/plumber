package ci

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestCI(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"file", "image", "services", "cache", "script", "variables", "jobs", "runners", "include", "run"}, configtest.Keys[CI]())
}

func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	for field, ctl := range reflect.ValueOf(got).Fields() {
		if ctl.Kind() == reflect.Struct {
			assert.True(t, ctl.FieldByName("Enabled").Bool(), "%s is off by default", field.Name)
		}
	}
	got.Image.ForbiddenTags.Tags[0] = "changed"
	assert.Equal(t, "latest", Default().Image.ForbiddenTags.Tags[0], "each call returns new lists")
}
