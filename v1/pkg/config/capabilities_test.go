package config

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCapabilitiesYAML(t *testing.T) {
	t.Parallel()
	got := CapabilitiesYAML()
	c, err := decode(t, string(got))
	require.NoError(t, err, "the output is a valid .plumber.yaml")
	assert.NotEmpty(t, c.Capabilities)
	got[0] = 0
	assert.NotEqual(t, got, CapabilitiesYAML())
}

func TestBuiltinCapabilities(t *testing.T) {
	t.Parallel()
	got := BuiltinCapabilities()
	names := make([]string, len(got))
	for i, c := range got {
		names[i] = c.Name
	}
	assert.Contains(t, names, "secrets_access")
	i := slices.IndexFunc(got, func(c Capability) bool { return c.Name == "secrets_access" })
	assert.Contains(t, got[i].Recognizers, Recognizer{Tool: "gitlab-secrets", GitlabKeywords: []string{"secrets"}})
}

func TestEffectiveCapabilities(t *testing.T) {
	t.Parallel()
	mine := Capability{Name: "secrets_access", Recognizers: []Recognizer{{Tool: "x", Commands: []string{"x *"}}}}
	extra := Capability{Name: "deploy", Recognizers: []Recognizer{{Commands: []string{"helm *"}}}}
	type want struct {
		first   []Capability
		builtin int
	}
	tests := []struct {
		name     string
		declared []Capability
		want     want
	}{
		{name: "none declared", want: want{first: []Capability{}, builtin: len(BuiltinCapabilities())}},
		{name: "a declared capability replaces the built-in one", declared: []Capability{mine}, want: want{first: []Capability{mine}, builtin: len(BuiltinCapabilities()) - 1}},
		{name: "a new one comes first", declared: []Capability{extra}, want: want{first: []Capability{extra}, builtin: len(BuiltinCapabilities())}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := EffectiveCapabilities(tt.declared)
			assert.Equal(t, tt.want, want{first: got[:len(tt.declared):len(tt.declared)], builtin: len(got) - len(tt.declared)})
		})
	}
}
