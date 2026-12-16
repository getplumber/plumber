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
		name string
		only []string
		skip []string
		want want
	}{
		{name: "no name, every control turned on", want: want{controls: []Control{a, b, c}, error: assert.NoError}},
		{name: "one control", only: []string{"a"}, want: want{controls: []Control{a}, error: assert.NoError}},
		{name: "duplicates", only: []string{"a", "a"}, want: want{controls: []Control{a}, error: assert.NoError}},
		{name: "order of all kept", only: []string{"c", "a"}, want: want{controls: []Control{a, c}, error: assert.NoError}},
		{
			name: "unknown and duplicate",
			only: []string{"nope", "a", "nope"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "unknown control names: nope (valid: a, b, c, off)")
			}},
		},
		{
			name: "a check is not a control",
			only: []string{"a.x"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "unknown control names: a.x (valid: a, b, c, off)")
			}},
		},
		{
			name: "turned off",
			only: []string{"a", "off"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "controls turned off in the configuration: off")
			}},
		},
		{name: "skip one", skip: []string{"b"}, want: want{controls: []Control{a, c}, error: assert.NoError}},
		{name: "only and skip", only: []string{"a", "b"}, skip: []string{"b"}, want: want{controls: []Control{a}, error: assert.NoError}},
		{name: "skip a control turned off", skip: []string{"off"}, want: want{controls: []Control{a, b, c}, error: assert.NoError}},
		{
			name: "skip an unknown name",
			skip: []string{"bogus", "a"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "unknown control names: bogus (valid: a, b, c, off)")
			}},
		},
		{
			name: "unknown in only and skip, each once",
			only: []string{"x"},
			skip: []string{"y", "x"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "unknown control names: x, y (valid: a, b, c, off)")
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Select(all, tt.only, tt.skip)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.controls, got)
		})
	}
}
