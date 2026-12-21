package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestCheckCapabilities(t *testing.T) {
	t.Parallel()
	const (
		gl = "gitlab:\n  pipeline:\n    authorized_runners:\n"
		gh = "github:\n  pipeline:\n    authorized_runners:\n"
	)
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
		{name: "not a list", yaml: "capabilities: deploy\n", want: want{"capabilities: the value has the wrong shape"}},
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
		{name: "a built-in scope", yaml: gl + "      enabled: true\n      applies_to: {capabilities: [secret_detection]}\n      forbidden_labels: [shared]\n"},
		{name: "a declared scope", yaml: "capabilities:\n  - name: deploy\n    recognizers: [{commands: [\"helm *\"]}]\n" + gl + "      applies_to: {capabilities: [deploy]}\n"},
		{name: "an unknown scope", yaml: gl + "      applies_to: {capabilities: [deploy]}\n", want: want{`gitlab.pipeline.authorized_runners: applies_to: no capability is named "deploy"`}},
		{
			name: "both scopes",
			yaml: gl + "      applies_to: {capabilities: [secrets_access], all_jobs: true}\n",
			want: want{"gitlab.pipeline.authorized_runners: applies_to: set capabilities or all_jobs, not both"},
		},
		{
			name: "a group on GitLab",
			yaml: gl + "      authorized_runners: [{group: prod}]\n",
			want: want{"gitlab.pipeline.authorized_runners: authorized_runners[0]: group is for GitHub, a GitLab runner has tags only"},
		},
		{name: "a group on GitHub", yaml: gh + "      authorized_runners: [{group: prod}]\n"},
		{name: "an empty entry", yaml: gl + "      authorized_runners: [{}]\n", want: want{"gitlab.pipeline.authorized_runners: authorized_runners[0]: set labels, group or both"}},
		{
			name: "a label that isn't a glob",
			yaml: gl + "      authorized_runners: [{labels: [\"[z-a]\"]}]\n",
			want: want{`gitlab.pipeline.authorized_runners: authorized_runners[0]: pattern "[z-a]" isn't a valid glob: invalid range: z-a`},
		},
		{
			name: "a forbidden label that isn't a glob",
			yaml: gl + "      forbidden_labels: [\"a\\\\\"]\n",
			want: want{`gitlab.pipeline.authorized_runners: forbidden_labels: pattern "a\\" isn't a valid glob: \ at end of pattern`},
		},
		{
			name: "on with no rule",
			yaml: gl + "      enabled: true\n",
			want: want{"gitlab.pipeline.authorized_runners: set at least one of authorized_runners, forbidden_labels and forbid_github_or_gitlab_hosted_runners"},
		},
		{name: "on with the hosted rule", yaml: gl + "      enabled: true\n      forbid_github_or_gitlab_hosted_runners: true\n"},
		{name: "a block of the wrong shape", yaml: gl + "      forbidden_labels: shared\n", want: want{"gitlab.pipeline.authorized_runners: the value has the wrong shape"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var settings map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &settings))
			got := want{}
			if err := checkCapabilities(settings); err != nil {
				got.error = err.Error()
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCheckGlob(t *testing.T) {
	t.Parallel()
	type want struct {
		error string
	}
	tests := []struct {
		glob string
		want want
	}{
		{glob: "*corp-[a-cx-z]?"},
		{glob: "[ab"},
		{glob: "[]a]"},
		{glob: `[\]]`},
		{glob: "[[:alpha:]]"},
		{glob: "${RUNNER_TAG}"},
		{glob: "[z-a]", want: want{"invalid range: z-a"}},
		{glob: `a\`, want: want{`\ at end of pattern`}},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			got := want{}
			if err := checkGlob(tt.glob); err != nil {
				got.error = err.Error()
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	settings := map[string]any{"a": map[string]any{"b": 1}, "c": 2}
	type want struct {
		value any
	}
	tests := []struct {
		name string
		key  string
		want want
	}{
		{name: "nested", key: "a.b", want: want{1}},
		{name: "missing", key: "a.x"},
		{name: "through a value", key: "c.d"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{value: lookup(settings, tt.key)})
		})
	}
}

func TestDecodeSetting(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
		value []string
	}
	tests := []struct {
		name  string
		value any
		want  want
	}{
		{name: "nil", want: want{error: assert.NoError}},
		{name: "a value", value: []any{"a"}, want: want{error: assert.NoError, value: []string{"a"}}},
		{name: "a value that doesn't encode", value: func() {}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out []string
			tt.want.error(t, decodeSetting(tt.value, &out))
			assert.Equal(t, tt.want.value, out)
		})
	}
}
