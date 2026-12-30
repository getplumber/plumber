package check

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func check(name string, enabled bool, needs ...Need) Check {
	return New(name, "p."+name, &tagsConfig{Enabled: enabled}, func(*document) (any, error) { return struct{}{}, nil }).WithNeeds(needs...)
}

func names(c Control) []string {
	var out []string
	for _, check := range c.Checks {
		out = append(out, check.Name)
	}
	return out
}

func TestNewControl(t *testing.T) {
	t.Parallel()
	x, y, off := check("x", true), check("y", true), check("off", false)
	tests := []struct {
		name   string
		config *tagsConfig
		checks []Check
		want   []string
		off    []Off
	}{
		{name: "checks on", config: &tagsConfig{Enabled: true}, checks: []Check{x, y}, want: []string{"x", "y"}},
		{name: "one check off", config: &tagsConfig{Enabled: true}, checks: []Check{x, off}, want: []string{"x"}, off: []Off{{Check: "a.off", Key: "a.off"}}},
		{name: "control off", config: &tagsConfig{}, checks: []Check{x, y}, off: []Off{{Check: "a.x", Key: "a"}, {Check: "a.y", Key: "a"}}},
		{name: "every check off", config: &tagsConfig{Enabled: true}, checks: []Check{off}, off: []Off{{Check: "a.off", Key: "a.off"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := NewControl("a", tt.config, tt.checks...)
			assert.Equal(t, "a", c.Name)
			assert.Equal(t, tt.want, names(c))
			assert.Equal(t, tt.off, c.Off)
		})
	}
}

func TestAnyReads(t *testing.T) {
	t.Parallel()
	type want struct {
		reads bool
	}
	tests := []struct {
		name string
		need Need
		want want
	}{
		{name: "a need of a check, optional or not", need: Need{Name: "a"}, want: want{reads: true}},
		{name: "another need", need: Need{Name: "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			controls := []Control{NewControl("c", &tagsConfig{Enabled: true}, check("x", true, Need{Name: "a", Optional: true}))}
			assert.Equal(t, tt.want.reads, AnyReads(controls, tt.need))
		})
	}
}

func TestNeeds(t *testing.T) {
	t.Parallel()
	a, b, optionalA := Need{Name: "a"}, Need{Name: "b"}, Need{Name: "a", Optional: true}
	tests := []struct {
		name     string
		controls []Control
		want     []Need
	}{
		{
			name: "the needs of every check of every control, once",
			controls: []Control{
				NewControl("c", &tagsConfig{Enabled: true}, check("x", true, a), check("y", true, b, optionalA)),
				NewControl("d", &tagsConfig{Enabled: true}, check("z", true, b)),
			},
			want: []Need{a, b},
		},
		{name: "no need", controls: []Control{NewControl("c", &tagsConfig{Enabled: true}, check("x", true))}},
		{name: "no control"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Needs(tt.controls...))
		})
	}
}

func TestControlOffWithAnalyzer(t *testing.T) {
	t.Parallel()
	c := NewControl("a", &tagsConfig{Enabled: true}, check("x", true), check("off", false)).OffWithAnalyzer()
	assert.Equal(t, Control{Name: "a", Off: []Off{{Check: "a.off"}, {Check: "a.x"}}}, c)
}
