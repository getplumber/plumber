package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/pkg/config/control"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

func TestControls(t *testing.T) {
	t.Parallel()
	on := control.Toggle{Enabled: true}
	tests := []struct {
		name string
		mise configmise.Mise
		want []string
	}{
		{name: "off", mise: configmise.Mise{Required: true}},
		{name: "on, nothing required", mise: configmise.Mise{Toggle: on}},
		{name: "required", mise: configmise.Mise{Toggle: on, Required: true}, want: []string{"required"}},
		{name: "lockfile", mise: configmise.Mise{Toggle: on, Lockfile: configmise.Lockfile{Toggle: on}}, want: []string{"lockfile"}},
		{name: "versions", mise: configmise.Mise{Toggle: on, Versions: configmise.Versions{Toggle: on}}, want: []string{"versions"}},
		{name: "sources", mise: configmise.Mise{Toggle: on, Sources: configmise.Sources{Toggle: on}}, want: []string{"sources"}},
		{name: "tasks", mise: configmise.Mise{Toggle: on, Tasks: configmise.Tasks{Toggle: on}}, want: []string{"tasks"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, c := range controls(&tt.mise) {
				assert.Equal(t, "mise", c.Name)
				for _, ck := range c.Checks {
					got = append(got, ck.Name)
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
