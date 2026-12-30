package jobs

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func TestWeakenedSecurityJobs(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Jobs.WeakenedSecurityJobs
	ck := WeakenedSecurityJobs(cfg)
	assert.Equal(t, "weakened_security_jobs", ck.Name)
	assert.Equal(t, "gitlab.ci.jobs.weakened_security_jobs", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, weakenedJobsOf(doc, cfg), got)
}

func TestWeakenedJobsOf(t *testing.T) {
	t.Parallel()
	on := configci.WeakenedSecurityJobs{SecurityJobPatterns: []string{"*-sast"}}
	on.AllowFailureMustBeFalse.Enabled = true
	on.RulesMustNotBeRedefined.Enabled = true
	tests := []struct {
		name string
		ci   *model.Config
		cfg  configci.WeakenedSecurityJobs
		want string
	}{
		{
			name: "each job with its allow_failure, when and rules, and the settings as flags",
			ci: &model.Config{Jobs: []model.Job{{
				Name: "semgrep-sast", Plumber: model.JobFacts{File: ".gitlab-ci.yml", Line: 3, Origin: "template", Include: "Jobs/SAST.gitlab-ci.yml", Overrides: []string{"rules"}, RuleWhens: []model.Keyword{{Value: "never", File: ".gitlab-ci.yml", Line: 7}}, OwnRules: true},
				AllowFailure: &model.Keyword{Value: "true", File: ".gitlab-ci.yml", Line: 4},
				When:         &model.Keyword{Value: "manual", File: ".gitlab-ci.yml", Line: 5},
			}}},
			cfg: on,
			want: `{
				"jobs": [{
					"name": "semgrep-sast", "file": ".gitlab-ci.yml", "line": 3, "origin": "template",
					"include": "Jobs/SAST.gitlab-ci.yml", "overrides": ["rules"], "in_include": false,
					"allow_failure": {"value": "true", "file": ".gitlab-ci.yml", "line": 4},
					"when": {"value": "manual", "file": ".gitlab-ci.yml", "line": 5},
					"rules": [{"value": "never", "file": ".gitlab-ci.yml", "line": 7}], "own_rules": true
				}],
				"config": {
					"security_job_patterns": ["*-sast"],
					"allow_failure_must_be_false": true, "when_must_not_be_manual": false, "rules_must_not_be_redefined": true
				}
			}`,
		},
		{
			name: "a job with none of them",
			ci:   &model.Config{Jobs: []model.Job{{Name: "build", Plumber: model.JobFacts{File: ".gitlab-ci.yml", Line: 1, Origin: "hardcoded"}}}},
			want: `{
				"jobs": [{"name": "build", "file": ".gitlab-ci.yml", "line": 1, "origin": "hardcoded", "include": "", "overrides": [], "in_include": false, "rules": [], "own_rules": false}],
				"config": {
					"security_job_patterns": [],
					"allow_failure_must_be_false": false, "when_must_not_be_manual": false, "rules_must_not_be_redefined": false
				}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(weakenedJobsOf(&document.Document{CI: tt.ci}, tt.cfg))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
