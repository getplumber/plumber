package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

func TestValidateCapabilities(t *testing.T) {
	t.Parallel()
	type want struct {
		error string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "nothing set"},
		{name: "a declared capability", yaml: "capabilities:\n  - name: deploy\n    recognizers:\n      - commands: [\"helm *\"]\n"},
		{name: "too many", yaml: "capabilities:\n" + strings.Repeat("  - name: x\n", maxCapabilities+1), want: want{"capabilities: at most 50 capabilities"}},
		{
			name: "a bad name",
			yaml: "capabilities:\n  - name: Deploy\n",
			want: want{`capabilities: "Deploy": a capability name is 1 to 64 lowercase letters, digits, underscores or hyphens`},
		},
		{
			name: "declared twice",
			yaml: "capabilities:\n  - name: x\n    recognizers: [{commands: [a]}]\n  - name: x\n    recognizers: [{commands: [b]}]\n",
			want: want{`capabilities: "x" is declared twice`},
		},
		{
			name: "too many recognizers",
			yaml: "capabilities:\n  - name: x\n    recognizers:\n" + strings.Repeat("      - commands: [a]\n", maxRecognizers+1),
			want: want{`capabilities: "x": at most 32 recognizers`},
		},
		{name: "a recognizer with no pattern", yaml: "capabilities:\n  - name: x\n    recognizers: [{tool: t}]\n", want: want{`capabilities: "x": recognizer 0 has no pattern`}},
		{
			name: "a tool with a control character",
			yaml: "capabilities:\n  - name: x\n    recognizers: [{tool: \"a\\tb\", commands: [a]}]\n",
			want: want{`capabilities: "x": recognizer 0: tool is 1 to 64 bytes with no control character`},
		},
		{
			name: "too many patterns",
			yaml: "capabilities:\n  - name: x\n    recognizers:\n      - images: [" + strings.TrimSuffix(strings.Repeat("a,", maxPatternsPerField+1), ",") + "]\n",
			want: want{`capabilities: "x": recognizer 0: images: at most 64 patterns`},
		},
		{
			name: "a pattern too long",
			yaml: "capabilities:\n  - name: x\n    recognizers: [{commands: [" + strings.Repeat("a", maxPatternBytes+1) + "]}]\n",
			want: want{`capabilities: "x": recognizer 0: commands: pattern "` + strings.Repeat("a", maxPatternBytes+1) + `" is 1 to 256 bytes with no control character`},
		},
		{
			name: "a pattern that isn't a glob",
			yaml: "capabilities:\n  - name: x\n    recognizers: [{gitlab_keywords: [\"[z-a]\"]}]\n",
			want: want{`capabilities: "x": recognizer 0: gitlab_keywords: pattern "[z-a]" isn't a valid glob: invalid range: z-a`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decodeYAML(t, tt.yaml)
			require.NoError(t, err)
			got := want{}
			if err := validateCapabilities(cfg.Capabilities); err != nil {
				got.error = err.Error()
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
