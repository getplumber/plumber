package policies_test

import (
	"context"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/getplumber/plumber/capability"
	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/control"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/testsupport/pipelines"
	"github.com/getplumber/plumber/policies"
)

// runnerRuleConfig is the configuration most fixtures run under: the corp runners, the
// on-demand runners and the corp group are authorized, a GPU label is forbidden, and the
// runners GitHub and GitLab.com operate are refused.
func runnerRuleConfig() *configuration.AuthorizedRunnersControlConfig {
	on := true
	return &configuration.AuthorizedRunnersControlConfig{
		Enabled: &on,
		AuthorizedRunners: []configuration.AuthorizedRunner{
			{Labels: []string{"corp", "linux"}},
			{Labels: []string{"runs-on=*", "runner=*"}},
			{Group: "corp-runners"},
		},
		ForbiddenLabels:                   []string{"*-gpu"},
		ForbidGithubOrGitlabHostedRunners: true,
	}
}

// TestIssue511_512_JobsAuthorizedRunners drives jobs_authorized_runners.rego through the
// production collectors, the capability annotation and the Go judgement
// (control.AuthorizedRunnersEngineConfig), on both providers. Each hit is the job and the
// code; a matrix job asking for two runners is listed twice.
func TestIssue511_512_JobsAuthorizedRunners(t *testing.T) {
	on := true
	everyJob := runnerRuleConfig()
	everyJob.AppliesTo = &configuration.RunnerRuleScope{AllJobs: true}
	hostedAndCorp := &configuration.AuthorizedRunnersControlConfig{
		Enabled:                           &on,
		AuthorizedRunners:                 []configuration.AuthorizedRunner{{Labels: []string{"corp", "linux"}}},
		ForbidGithubOrGitlabHostedRunners: true,
	}
	tests := []struct {
		name      string
		provider  string
		gitlabURL string
		file      string
		config    *configuration.AuthorizedRunnersControlConfig
		want      []string
	}{
		{
			name: "github unauthorized", provider: configuration.ProviderGitHub,
			file: "ISSUE-511/github/violation.workflow.yml", config: runnerRuleConfig(),
			want: []string{
				"ISSUE-511 violation.workflow/gpu", "ISSUE-511 violation.workflow/gpu-mixed-case",
				"ISSUE-511 violation.workflow/group", "ISSUE-511 violation.workflow/group-labels",
				"ISSUE-511 violation.workflow/hosted", "ISSUE-511 violation.workflow/hosted-mixed-case",
				"ISSUE-511 violation.workflow/matrix", "ISSUE-511 violation.workflow/matrix",
				"ISSUE-511 violation.workflow/other",
			},
		},
		{
			name: "github clean, on-demand runners never unknowable", provider: configuration.ProviderGitHub,
			file: "ISSUE-511/github/clean.workflow.yml", config: runnerRuleConfig(),
		},
		{
			name: "gitlab.com unauthorized", provider: configuration.ProviderGitLab, gitlabURL: "https://gitlab.com",
			file: "ISSUE-511/gitlab/violation.gitlab-ci.yml", config: runnerRuleConfig(),
			want: []string{"ISSUE-511 corp-only", "ISSUE-511 matrix", "ISSUE-511 saas", "ISSUE-511 untagged"},
		},
		{
			name: "gitlab clean, default tags inherited", provider: configuration.ProviderGitLab, gitlabURL: "https://gitlab.com",
			file: "ISSUE-511/gitlab/clean.gitlab-ci.yml", config: runnerRuleConfig(),
		},
		{
			name: "gitlab trigger job runs on no runner", provider: configuration.ProviderGitLab, gitlabURL: "https://gitlab.com",
			file: "ISSUE-511/gitlab/trigger.gitlab-ci.yml", config: everyJob,
			want: []string{"ISSUE-511 untagged"},
		},
		{
			name: "github expressions that could hold a forbidden label", provider: configuration.ProviderGitHub,
			file: "ISSUE-512/github/violation.workflow.yml", config: runnerRuleConfig(),
			want: []string{"ISSUE-512 violation.workflow/extra-label", "ISSUE-512 violation.workflow/input-runner", "ISSUE-512 violation.workflow/maybe-hosted"},
		},
		{
			name: "github expressions deciding the hosted runner or the authorized entry", provider: configuration.ProviderGitHub,
			file: "ISSUE-512/github/violation.workflow.yml", config: hostedAndCorp,
			want: []string{"ISSUE-512 violation.workflow/input-runner", "ISSUE-512 violation.workflow/maybe-hosted"},
		},
		{
			name: "gitlab variable tags", provider: configuration.ProviderGitLab, gitlabURL: "https://gitlab.com",
			file: "ISSUE-512/gitlab/violation.gitlab-ci.yml", config: runnerRuleConfig(),
			want: []string{"ISSUE-512 corp-variable", "ISSUE-512 variable-tag"},
		},
	}
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := []string{filepath.Join("testdata", tc.file)}
			var pipeline *ir.NormalizedPipeline
			if tc.provider == configuration.ProviderGitHub {
				pipeline = pipelines.GitHubFromFiles(t, files)
			} else {
				pipeline = pipelines.GitLabFromFiles(t, files)
			}
			capability.Annotate(pipeline, nil)
			cfg := map[string]any{"jobsMustRunOnAuthorizedRunners": control.AuthorizedRunnersEngineConfig(tc.config, pipeline, tc.provider, tc.gitlabURL)}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			var got []string
			for _, f := range findings {
				if f.Code == "ISSUE-511" || f.Code == "ISSUE-512" {
					got = append(got, f.Code+" "+f.Job)
				}
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
				for _, f := range findings {
					t.Logf("%s %s", f.Code, f.Message)
				}
			}
		})
	}
}
