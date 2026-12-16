package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

type tagsConfig struct {
	Enabled bool
	Tags    []string
}

func (c *tagsConfig) IsEnabled() bool { return c.Enabled }

func TestNewControl(t *testing.T) {
	t.Parallel()
	x := Check{Name: "x", Config: &tagsConfig{Enabled: true, Tags: []string{"x"}}}
	y := Check{Name: "y", Config: &tagsConfig{Enabled: true, Tags: []string{"y"}}}
	off := Check{Name: "off", Config: &tagsConfig{Tags: []string{"off"}}}
	type want struct {
		control Control
	}
	tests := []struct {
		name   string
		config *tagsConfig
		checks []Check
		want   want
	}{
		{name: "checks on", config: &tagsConfig{Enabled: true}, checks: []Check{x, y}, want: want{control: Control{Name: "a", Checks: []Check{x, y}}}},
		{name: "one check off", config: &tagsConfig{Enabled: true}, checks: []Check{x, off}, want: want{control: Control{Name: "a", Checks: []Check{x}}}},
		{name: "control off", config: &tagsConfig{}, checks: []Check{x, y}, want: want{control: Control{Name: "a"}}},
		{name: "every check off", config: &tagsConfig{Enabled: true}, checks: []Check{off}, want: want{control: Control{Name: "a"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.control, NewControl("a", tt.config, tt.checks...))
		})
	}
}
