package configuration

import (
	"reflect"
	"strings"
	"testing"
)

// validate refuses at load what would make jobsMustRunOnAuthorizedRunners assert something
// other than what was written; a block with nothing set is left to the config_required lane.
func TestAuthorizedRunnersControlConfig_Validate(t *testing.T) {
	on := true
	tests := map[string]struct {
		config AuthorizedRunnersControlConfig
		want   string
	}{
		"rules set": {config: AuthorizedRunnersControlConfig{
			Enabled:           &on,
			AuthorizedRunners: []AuthorizedRunner{{Labels: []string{"runs-on=${{ github.run_id }}"}}, {Group: "corp-*"}},
			ForbiddenLabels:   []string{"*-gpu"},
		}},
		"nothing set": {config: AuthorizedRunnersControlConfig{Enabled: &on}},
		"scope without a rule": {
			config: AuthorizedRunnersControlConfig{Enabled: &on, AppliesTo: &RunnerRuleScope{AllJobs: true}},
			want:   "set at least one of authorizedRunners, forbiddenLabels or forbidGithubOrGitlabHostedRunners",
		},
		"capabilities and allJobs": {
			config: AuthorizedRunnersControlConfig{AppliesTo: &RunnerRuleScope{AllJobs: true, Capabilities: []string{"x"}}},
			want:   "set capabilities or allJobs, not both",
		},
		"empty entry": {
			config: AuthorizedRunnersControlConfig{AuthorizedRunners: []AuthorizedRunner{{}}},
			want:   "authorizedRunners[0]: set labels, group or both",
		},
		"invalid label glob": {
			config: AuthorizedRunnersControlConfig{AuthorizedRunners: []AuthorizedRunner{{Labels: []string{"corp["}}}},
			want:   `pattern "corp[" is not a valid glob`,
		},
		"invalid group glob": {
			config: AuthorizedRunnersControlConfig{AuthorizedRunners: []AuthorizedRunner{{Labels: []string{"linux"}}, {Group: "corp["}}},
			want:   `authorizedRunners[1]: pattern "corp[" is not a valid glob`,
		},
		"invalid forbidden glob": {
			config: AuthorizedRunnersControlConfig{ForbiddenLabels: []string{`gpu\`}},
			want:   "forbiddenLabels: pattern",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := tc.config.validate()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// ScopeCapabilities: appliesTo's capabilities, else secrets_access; nil for every job.
func TestAuthorizedRunnersControlConfig_ScopeCapabilities(t *testing.T) {
	tests := map[string]struct {
		scope *RunnerRuleScope
		want  []string
	}{
		"unset":        {want: []string{"secrets_access"}},
		"empty":        {scope: &RunnerRuleScope{}, want: []string{"secrets_access"}},
		"capabilities": {scope: &RunnerRuleScope{Capabilities: []string{"code_signing"}}, want: []string{"code_signing"}},
		"every job":    {scope: &RunnerRuleScope{AllJobs: true}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			c := &AuthorizedRunnersControlConfig{AppliesTo: tc.scope}
			if got := c.ScopeCapabilities(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
