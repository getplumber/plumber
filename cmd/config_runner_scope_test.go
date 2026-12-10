package cmd

import (
	"testing"

	"github.com/sirupsen/logrus"

	"github.com/getplumber/plumber/capability"
	"github.com/getplumber/plumber/configuration"
)

// TestWarnUndeclaredRunnerScope pins config view's warning: once per provider whose
// enabled jobsMustRunOnAuthorizedRunners names in appliesTo a capability the effective list
// does not declare, never for the default secrets_access scope, every job, or a disabled
// control.
func TestWarnUndeclaredRunnerScope(t *testing.T) {
	on, off := true, false
	block := func(enabled *bool, scope *configuration.RunnerRuleScope) *configuration.AuthorizedRunnersControlConfig {
		return &configuration.AuthorizedRunnersControlConfig{Enabled: enabled, AppliesTo: scope, ForbidGithubOrGitlabHostedRunners: true}
	}
	undeclared := &configuration.RunnerRuleScope{Capabilities: []string{"code_signing", "sbom_signing"}}
	tests := map[string]struct {
		gitlab, github *configuration.AuthorizedRunnersControlConfig
		want           []string
	}{
		"default scope":           {gitlab: block(&on, nil), github: block(&on, nil)},
		"every job":               {github: block(&on, &configuration.RunnerRuleScope{AllJobs: true})},
		"undeclared on github":    {gitlab: block(&on, nil), github: block(&on, undeclared), want: []string{"github"}},
		"undeclared on both":      {gitlab: block(&on, undeclared), github: block(&on, undeclared), want: []string{"gitlab", "github"}},
		"undeclared but disabled": {github: block(&off, undeclared)},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			pc := &configuration.PlumberConfig{
				GitLab: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{JobsMustRunOnAuthorizedRunners: tc.gitlab}},
				GitHub: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{JobsMustRunOnAuthorizedRunners: tc.github}},
			}
			hook := capturedLog(t)
			warnUndeclaredRunnerScope(pc, capability.Builtin())
			var got []string
			for _, e := range hook.AllEntries() {
				if e.Level == logrus.WarnLevel {
					got = append(got, e.Data["provider"].(string))
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("warned for %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("warned for %v, want %v", got, tc.want)
				}
			}
		})
	}
}
