package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigValidateRunners(t *testing.T) {
	t.Parallel()
	const (
		gl = "gitlab:\n  ci:\n    runners:\n      authorized_runners:\n"
		gh = "github:\n  workflow:\n    runners:\n      authorized_runners:\n"
	)
	type want struct {
		error string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "the default"},
		{name: "a built-in scope", yaml: gl + "        enabled: true\n        applies_to: {capabilities: [secret_detection]}\n        forbidden_labels: [shared]\n"},
		{name: "a declared scope", yaml: "capabilities:\n  - name: deploy\n    recognizers: [{commands: [\"helm *\"]}]\n" + gl + "        applies_to: {capabilities: [deploy]}\n"},
		{name: "an unknown scope", yaml: gl + "        applies_to: {capabilities: [deploy]}\n", want: want{`gitlab.ci.runners.authorized_runners: applies_to: no capability is named "deploy"`}},
		{
			name: "both scopes",
			yaml: gl + "        applies_to: {capabilities: [secrets_access], all_jobs: true}\n",
			want: want{"gitlab.ci.runners.authorized_runners: applies_to: set capabilities or all_jobs, not both"},
		},
		{
			name: "a group on GitLab",
			yaml: gl + "        authorized_runners: [{group: prod}]\n",
			want: want{"gitlab.ci.runners.authorized_runners: authorized_runners[0]: group is for GitHub, a GitLab runner has tags only"},
		},
		{name: "a group on GitHub", yaml: gh + "        authorized_runners: [{group: prod}]\n"},
		{name: "an empty entry", yaml: gl + "        authorized_runners: [{}]\n", want: want{"gitlab.ci.runners.authorized_runners: authorized_runners[0]: set labels, group or both"}},
		{
			name: "a label that isn't a glob",
			yaml: gl + "        authorized_runners: [{labels: [\"[z-a]\"]}]\n",
			want: want{`gitlab.ci.runners.authorized_runners: authorized_runners[0]: pattern "[z-a]" isn't a valid glob: invalid range: z-a`},
		},
		{
			name: "a forbidden label that isn't a glob",
			yaml: gl + "        forbidden_labels: [\"a\\\\\"]\n",
			want: want{`gitlab.ci.runners.authorized_runners: forbidden_labels: pattern "a\\" isn't a valid glob: \ at end of pattern`},
		},
		{
			name: "on with no rule",
			yaml: gl + "        enabled: true\n",
			want: want{"gitlab.ci.runners.authorized_runners: set at least one of authorized_runners, forbidden_labels and forbid_github_or_gitlab_hosted_runners"},
		},
		{name: "on with the hosted rule", yaml: gl + "        enabled: true\n        forbid_github_or_gitlab_hosted_runners: true\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decodeYAML(t, tt.yaml)
			require.NoError(t, err)
			got := want{}
			if err := cfg.validateRunners(); err != nil {
				got.error = err.Error()
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestValidateGlob(t *testing.T) {
	t.Parallel()
	tests := []struct {
		glob  string
		error assert.ErrorAssertionFunc
	}{
		{glob: "corp-*", error: assert.NoError},
		{glob: "[z-a]", error: assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			tt.error(t, validateGlob(tt.glob))
		})
	}
}
