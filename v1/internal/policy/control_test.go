package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

type tagsConfig struct {
	Tags []string
}

type toggledConfig struct {
	Enabled bool
}

func (c toggledConfig) On() bool { return c.Enabled }

func TestAdd(t *testing.T) {
	t.Parallel()
	x := &tagsConfig{Tags: []string{"x"}}
	type want struct {
		controls []Control
	}
	tests := []struct {
		name   string
		config *tagsConfig
		want   want
	}{
		{name: "set", config: x, want: want{controls: []Control{{Path: "a.x", Config: x}}}},
		{name: "nil, turned off", want: want{controls: []Control{{Path: "a.x"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.controls, Add(nil, "a.x", tt.config))
		})
	}
}

// TestAddToggled checks a config with an On method: it runs only when On
// reports true.
func TestAddToggled(t *testing.T) {
	t.Parallel()
	on := &toggledConfig{Enabled: true}
	type want struct {
		controls []Control
	}
	tests := []struct {
		name   string
		config *toggledConfig
		want   want
	}{
		{name: "on", config: on, want: want{controls: []Control{{Path: "a.x", Config: on}}}},
		{name: "off", config: &toggledConfig{}, want: want{controls: []Control{{Path: "a.x"}}}},
		{name: "nil", want: want{controls: []Control{{Path: "a.x"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.controls, Add(nil, "a.x", tt.config))
		})
	}
}

func TestSelect(t *testing.T) {
	t.Parallel()
	x := Control{Path: "a.x", Config: &tagsConfig{Tags: []string{"x"}}}
	y := Control{Path: "a.y", Config: &tagsConfig{Tags: []string{"y"}}}
	z := Control{Path: "b.z", Config: &tagsConfig{Tags: []string{"z"}}}
	off := Control{Path: "b.off"}
	all := []Control{x, y, z, off}
	type want struct {
		controls []Control
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		names []string
		want  want
	}{
		{name: "no name, every control turned on", want: want{controls: []Control{x, y, z}, error: assert.NoError}},
		{name: "one control", names: []string{"a.x"}, want: want{controls: []Control{x}, error: assert.NoError}},
		{name: "duplicates", names: []string{"a.x", "a.x"}, want: want{controls: []Control{x}, error: assert.NoError}},
		{name: "order of all kept", names: []string{"b.z", "a.x"}, want: want{controls: []Control{x, z}, error: assert.NoError}},
		{
			name:  "unknown and duplicate",
			names: []string{"nope", "a.x", "nope", "a"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "unknown control names: nope, a (valid: a.x, a.y, b.off, b.z)")
			}},
		},
		{
			name:  "turned off",
			names: []string{"a.x", "b.off"},
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "controls turned off in the configuration: b.off")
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
