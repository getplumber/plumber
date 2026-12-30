package runner

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestLabelSyntaxSettings(t *testing.T) {
	t.Parallel()
	type want struct {
		scope        RunnerScope
		labels       [][]string
		groups       []string
		forbidden    []string
		hosted       bool
		capabilities []string
	}
	deploy := config.Capability{Name: "deploy", Recognizers: []config.Recognizer{{Tool: "helm", Commands: []string{"helm *"}}}}
	tests := []struct {
		name     string
		cfg      setting.AuthorizedRunners
		declared []config.Capability
		want     want
	}{
		{
			name: "the jobs that read secrets by default",
			want: want{scope: RunnerScope{Capabilities: []string{"secrets_access"}}, capabilities: []string{"secret_detection", "secrets_access"}},
		},
		{
			name: "every job: no capability to look for",
			cfg:  setting.AuthorizedRunners{AppliesTo: setting.RunnerScope{AllJobs: true}},
			want: want{scope: RunnerScope{Capabilities: []string{}, AllJobs: true}},
		},
		{
			name: "every setting, a declared capability first",
			cfg: setting.AuthorizedRunners{
				AppliesTo: setting.RunnerScope{Capabilities: []string{"deploy"}}, ForbiddenLabels: []string{"*-gpu"}, ForbidGithubOrGitlabHostedRunners: true,
				AuthorizedRunners: []setting.AuthorizedRunner{{Labels: []string{"corp", "linux"}}, {Group: "mac-*"}},
			},
			declared: []config.Capability{deploy},
			want: want{
				scope:  RunnerScope{Capabilities: []string{"deploy"}},
				labels: [][]string{{"(?s)^corp$", "(?s)^linux$"}, nil}, groups: []string{"(?s)^mac-.*$"}, forbidden: []string{"(?s)^.*-gpu$"}, hosted: true,
				capabilities: []string{"deploy", "secret_detection", "secrets_access"},
			},
		},
	}
	regexes := func(patterns []LabelPattern) []string {
		var out []string
		for _, p := range patterns {
			out = append(out, p.Regex)
		}
		return out
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := dollars.Settings(tt.cfg, tt.declared)
			got := want{scope: s.AppliesTo, forbidden: regexes(s.ForbiddenLabels), hosted: s.ForbidHosted}
			for _, entry := range s.AuthorizedRunners {
				got.labels = append(got.labels, regexes(entry.Labels))
				if entry.Group != nil {
					got.groups = append(got.groups, entry.Group.Regex)
				}
			}
			for _, c := range s.Capabilities {
				got.capabilities = append(got.capabilities, c.Name)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
