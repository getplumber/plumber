package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestControls(t *testing.T) {
	t.Parallel()
	defaults := configmise.Default()
	defaults.Enabled = true
	off := configtest.EnableAll(configmise.Default())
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
		{name: "every check", mise: configtest.EnableAll(configmise.Default()), want: []string{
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
