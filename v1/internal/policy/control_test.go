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

func TestSelect(t *testing.T) {
	t.Parallel()
	a := Control{Name: "a", Checks: []Check{{Name: "x", Config: &tagsConfig{Enabled: true, Tags: []string{"x"}}}}}
	b := Control{Name: "b", Checks: []Check{{Name: "y", Config: &tagsConfig{Enabled: true, Tags: []string{"y"}}}}}
	c := Control{Name: "c", Checks: []Check{{Name: "z", Config: &tagsConfig{Enabled: true, Tags: []string{"z"}}}}}
	off := Control{Name: "off"}
	all := []Control{a, b, c, off}
	type want struct {
		controls []Control
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		names []string
		want  want
	}{
		{name: "no name, every control turned on", want: want{controls: []Control{a, b, c}, error: assert.NoError}},
		{name: "one control", names: []string{"a"}, want: want{controls: []Control{a}, error: assert.NoError}},
		{name: "duplicates", names: []string{"a", "a"}, want: want{controls: []Control{a}, error: assert.NoError}},
		{name: "order of all kept", names: []string{"c", "a"}, want: want{controls: []Control{a, c}, error: assert.NoError}},
		{
			name:  "unknown and duplicate",
			names: []string{"nope", "a", "nope"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "unknown control names: nope (valid: a, b, c, off)")
			}},
		},
		{
			name:  "a check is not a control",
			names: []string{"a.x"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "unknown control names: a.x (valid: a, b, c, off)")
			}},
		},
		{
			name:  "turned off",
			names: []string{"a", "off"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "controls turned off in the configuration: off")
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Select(all, tt.names)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.controls, got)
		})
	}
}
