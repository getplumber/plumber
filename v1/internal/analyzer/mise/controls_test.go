package mise

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestControls(t *testing.T) {
	t.Parallel()
	defaults := configmise.Default()
	defaults.Enabled = true
	off := everyCheckOn()
	off.Enabled = false
	tests := []struct {
		name string
		mise *configmise.Mise
		want []string
	}{
		{name: "the block is off", mise: off},
		{name: "the default, turned on", mise: defaults, want: []string{
			"config.local_files", "lockfile.committed", "lockfile.locked_tools", "lockfile.checksums", "lockfile.provenance",
			"lockfile.platforms", "lockfile.format", "versions.forbidden_versions",
		}},
		{name: "every check", mise: everyCheckOn(), want: []string{
			"config.required", "config.local_files", "lockfile.committed", "lockfile.locked_tools", "lockfile.checksums", "lockfile.provenance",
			"lockfile.platforms", "lockfile.format", "versions.forbidden_versions", "sources.tools", "sources.registries", "sources.replacements",
			"sources.options", "tasks.required_tasks",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, c := range controls(tt.mise) {
				for _, ck := range c.Checks {
					assert.Equal(t, "mise."+c.Name+"."+ck.Name, ck.Policy)
					got = append(got, c.Name+"."+ck.Name)
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func everyCheckOn() *configmise.Mise {
	mise := configmise.Default()
	mise.Enabled = true
	for field, ctl := range reflect.ValueOf(mise).Elem().Fields() {
		if field.Anonymous || ctl.Kind() != reflect.Struct {
			continue
		}
		for check, value := range ctl.Fields() {
			if !check.Anonymous {
				value.FieldByName("Enabled").SetBool(true)
			}
		}
	}
	return mise
}
